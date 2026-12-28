// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Build, run and test stafeto. Usage: `cargo xtask <command>`.

mod low_lpi;
#[macro_use]
mod out;
mod pi5;
mod pi5_ssh;
mod ramfs_room;
mod reboot;
mod step_line;

mod caught;
#[cfg(test)]
mod change_release_reply_tests;
mod coverage;
#[cfg(test)]
#[path = "../../lib/posix-abi/src/drain_hooks.rs"]
mod drain_hooks;
#[cfg(test)]
#[path = "../../lib/posix-sync/src/fast_bank.rs"]
mod fast_bank;
#[cfg(test)]
mod fast_bank_tests;
#[cfg(test)]
#[path = "../../lib/posix-abi/src/fast_events.rs"]
mod fast_events;
#[cfg(test)]
mod fast_events_tests;
#[cfg(test)]
#[path = "../../lib/posix-abi/src/fast_tickets.rs"]
mod fast_tickets;
#[cfg(test)]
#[path = "../../tests/posix-threads/src/futex_deadline.rs"]
mod futex_deadline;
#[cfg(test)]
#[path = "../../tests/posix-threads/src/futex_watchdog.rs"]
mod futex_watchdog;
#[cfg(test)]
mod lock_fields_tests;
#[cfg(test)]
#[path = "../../lib/posix-abi/src/long_end.rs"]
mod long_end;
#[cfg(test)]
mod long_end_tests;
#[cfg(test)]
#[path = "../../lib/posix-abi/src/relibc/lifetime.rs"]
mod owner_lifetime;
#[cfg(test)]
#[path = "../../lib/posix-sync/src/raising.rs"]
mod raising;
#[cfg(test)]
mod raising_tests;
#[cfg(test)]
#[path = "../../lib/rt/src/service/sample.rs"]
mod service_sample;
#[cfg(test)]
mod wfd_lock_tests;

mod abi_fingerprint;
mod abi_numbers;
mod armed;
mod aws;
mod aws_otel;
mod base_image;
mod bash_dialog;
mod blk_probe;
mod boot_timeline;
mod boot_timeline_run;
mod budget_hog;
mod budget_journal;
mod busybox_tests;
mod carry;
mod checked_lld;
mod ci;
#[cfg(test)]
mod ci_reach;
mod ci_scope;
mod clock_probe;
mod comp_probe;
mod console_flood;
mod console_lines;
mod core_dump;
mod cpus_dialog;
mod crate_breaks;
mod cwrelay_guest;
mod cxx_probe;
mod cyrillic;
mod data_image;
mod data_posix;
mod data_probe;
mod debug_breaks;
mod debug_command;
mod debug_image;
mod debug_probe;
mod debug_serial;
mod debug_target;
mod deqp;
mod desk;
mod desk_scenario;
mod device_tree;
mod disasm;
mod display_probe;
mod doom;
mod efi;
mod efi_disk;
mod efi_ladder;
mod efi_tpm;
mod efi_vpn;
mod entropy;
mod evidence;
mod evidence_claims;
mod fast_layer;
mod fast_nginx;
mod fast_probe;
mod fast_scale;
mod fast_switch;
mod focus_probe;
mod frame_image;
mod frame_probe;
mod fstack_device;
mod fstack_probe;
mod gles_pbuffer;
mod gles_probe;
mod gles_window;
mod gpu_probe;
mod guards;
mod host_breaks;
mod htop_dialog;
mod image;
mod image_listing;
mod image_variants;
mod init_lines;
mod init_reserve;
mod init_wait;
mod input_probe;
mod jobs;
mod kernel_size;
mod keys;
mod late_connect;
mod layer_cli;
mod layer_client;
mod layer_cut_ops;
mod layer_load;
mod layer_names;
mod layer_posix;
mod layer_probe;
mod layer_reads;
mod layer_restart;
mod layer_seal;
mod layer_steps;
mod layer_tamper;
mod layer_time;
mod levels_doc;
mod levels_dump;
mod libc_names;
mod libc_test;
mod limits;
mod limits_doc;
mod linux_guest;
mod local_relibc;
mod log_quiet;
mod lpi_gate;
mod lvgl;
mod lvgl_image;
#[cfg(test)]
mod lvgl_scenario;
mod measure;
mod monitor;
mod musl_abi;
mod nano_dialog;
mod native_scopes;
#[cfg(test)]
#[path = "../../lib/posix-thread/tests/native_stop_barrier.rs"]
mod native_stop_barrier_tests;
mod ncdu_dialog;
mod net;
mod net_bench;
mod net_curl;
mod net_ec2_key;
mod net_ntp;
mod net_probe;
mod net_restart;
mod net_sftp;
mod net_ssh;
mod net_tls;
mod net_trace;
mod net_try;
mod net_vz;
mod net_wget;
mod netd_demand;
mod netd_quota;
mod never_policy;
mod nginx_bench;
mod nginx_cache;
mod nginx_probe;
mod notices;
mod obj_sites;
mod openposix;
mod ostest;
mod otel_live;
mod packages;
mod pc_profile;
mod pci_walk;
mod pkg;
mod pkg_probe;
mod pkg_probes;
mod pkg_repro;
mod pkg_sign;
mod pkg_slot;
mod pkg_states;
mod posix_display;
mod posix_fdx;
mod posix_net;
mod posix_window;
mod probe_ca;
#[cfg(test)]
mod probe_kernel_rule;
mod proc_budgets;
mod qemu;
mod release;
mod release_docs;
mod repo;
mod resign;
mod ring;
mod rootfs;
mod rta;
mod rtbench;
mod rtbench2;
mod rtbench_check;
mod safe_mode;
mod scan_replay;
mod script_exec;
mod sd_probe;
mod service_budget;
mod smp_check;
mod smp_speedup;
mod smp_stacks;
mod smpmeasure;
mod store_probe;
mod stubs;
mod switch_aligned;
mod switch_gate;
mod switch_response;
mod switch_stamps;
mod symbolize;
mod untag;
mod users;
mod vi_dialog;
mod vpn_boot_data;
mod vpn_writes;
mod vz;
mod wake_latency;
mod wake_rows;
mod watch_slow;
mod watchdog_probe;
mod wcet;
mod wfc;
mod wfd;
mod window;
mod window_gate;
mod window_so;
mod wl_pair;
mod workflows;

pub(crate) use host_breaks::{DATAFS_BREAKS, datafs_breaks, datafs_deep, ena_breaks, nvme_breaks};
#[cfg(test)]
use host_breaks::{
    DATAFS_DEEP_BREAKS, DATAFS_HEAVY_TESTS, datafs_breaks_chosen, datafs_deep_runs,
    datafs_test_runs,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, exit};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const KERNEL_TARGET: &str = "aarch64-unknown-none-softfloat";
/// Spec 14: programs, which run at EL0, are built for this target.
const PROGRAM_TARGET: &str = "aarch64-unknown-none";
/// The stack of init's first thread, in bytes, which init's program asks
/// the kernel for (lib/bootimg); the size is ours.
const INIT_STACK_SIZE: u32 = 80 * 1024;
/// The stack of a child of the test init (tests/child), which its loader
/// maps (rt::loader).
const CHILD_STACK_SIZE: u32 = 16 * 1024;
/// The stack of the probe of the RAM service: the startup list of the layer's
/// files (`posix_fs::Late`) and its checks of the table of descriptors need
/// more than a child's.
const RAMFS_PROBE_STACK_SIZE: u32 = 32 * 1024;
/// The main stack of a POSIX program: its requests on its files run on its
/// own stack, under the lock of the layer, with no file worker. A program of a
/// boot image keeps this size (init maps it, the loader's 1 MiB is for programs
/// started from a file), and `RLIMIT_STACK` says 1 MiB for it all the same.
const POSIX_STACK_SIZE: u32 = 64 * 1024;
/// The stack of a test service (tests/svc), which init's loader maps.
const SVC_STACK_SIZE: u32 = 16 * 1024;
/// The stack of the RAM file service: its start reads the table of the boot
/// image (services/ramfs/src/tree.rs) on top of the start data, and its
/// loop holds the table of its sessions.
const RAMFS_STACK_SIZE: u32 = 48 * 1024;
/// The pipe service's stack: its state (the pipes, the long operations,
/// the clones) lies in its `.bss`, and a request copies up to 1 KiB.
const PIPE_STACK_SIZE: u32 = 32 * 1024;
/// The stacks of the UART driver (services/uart) and of the shell
/// (apps/shell), which init's loader maps.
const UART_STACK_SIZE: u32 = 16 * 1024;
const SHELL_STACK_SIZE: u32 = 16 * 1024;
/// The terminal service's stack: its state lies in its `.bss`, and a
/// request copies up to 1 KiB.
const TTY_STACK_SIZE: u32 = 32 * 1024;
/// The stack of `cwrelay`: the TLS handshake of OpenSSL and the request of libcurl keep frames of
/// tens of KiB, and the 8 MiB of the record's quota hold the stack, the image and the heap.
const CWRELAY_STACK_SIZE: u32 = 256 * 1024;
/// The CloudWatch reporter (services/cwrelay) in the images with the network service of EC2: the
/// record of init's table that starts it, off until the user data opts in.
const CWRELAY_PROGRAM: ImageProgram = ("cwrelay", "cwrelay", CWRELAY_STACK_SIZE, &[]);
/// Turns the console feed of `cwrelay` on in a list of programs: init keeps the mirror of the
/// console and maps it read-only into the reporter (`uart-mirror`), the UART driver writes it
/// (`mirror`), and the reporter reads it (`console-mirror`).
fn console_feed(programs: &mut [ImageProgram]) {
    for program in programs {
        let more = match program.0 {
            "init" => "uart-mirror",
            "uart" => "mirror",
            "cwrelay" => "console-mirror",
            _ => continue,
        };
        if program.3.contains(&more) {
            continue;
        }
        let mut features = program.3.to_vec();
        features.push(more);
        program.3 = Box::leak(features.into_boxed_slice());
    }
}

/// A program of a boot image: its file's name in the image, the package
/// that builds it for EL0, the size of its stack and the features of the
/// package it builds with.
type ImageProgram = (&'static str, &'static str, u32, &'static [&'static str]);
/// The programs of the boot image of the normal build, of the test init's
/// runs, of the runs of init's test table and of the two tables init
/// refuses (spec 15.2). Init comes first (spec 13.1). The driver of the
/// image that ships has the method CRASH in subproject 1 (spec 13.5). The
/// shell of this image (`boot.img`, the image of the console dialog and of
/// the runs of QEMU) has the command `logburst` (feature `log-burst`) for
/// the probes of the console's drivers. The release images (`boot-base.img`,
/// `boot-full.img`, `boot-aws.img`) are built from SHELL_SERVICES and hold a
/// shell without it (`no_release_image_has_the_log_burst_shell`).
const BOOT_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &[]),
    ("uart", "uart", UART_STACK_SIZE, &["crash"]),
    ("shell", "shell", SHELL_STACK_SIZE, &["log-burst"]),
];
/// The boot image of Apple VZ: init with its VZ table, the driver of the
/// Virtio console with CRASH, as the image that ships on QEMU, and the shell.
const VZ_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["vz"]),
    (
        "virtio-console",
        "virtio-console",
        UART_STACK_SIZE,
        &["crash"],
    ),
    ("shell", "shell", SHELL_STACK_SIZE, &[]),
];
const RTBENCH_PROGRAMS: [ImageProgram; 1] = [("init", "rtbench", INIT_STACK_SIZE, &[])];
/// The probe of the time budgets (budget_hog.rs), as init.
const BUDGET_HOG_PROGRAMS: [ImageProgram; 1] = [("init", "budget-hog", INIT_STACK_SIZE, &[])];
/// The probe of the time budgets of the RAM, pipe and terminal services (service_budget.rs):
/// the three services, the quiet driver of the console (the program of the probe of the
/// terminal, role `S`) and the probe.
const SERVICE_BUDGET_PROGRAMS: [ImageProgram; 6] = [
    ("init", "init", INIT_STACK_SIZE, &["table-service-budget"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &[]),
    ("tty-probe", "tty-probe", SVC_STACK_SIZE, &[]),
    ("service-budget", "service-budget", SVC_STACK_SIZE, &[]),
];
/// The same with the service at index `at` of the list binding no budget
/// (`break-budget-unbound`, `cargo xtask budget-breaks`).
const fn service_budget_unbound(at: usize) -> [ImageProgram; 6] {
    let mut programs = SERVICE_BUDGET_PROGRAMS;
    programs[at].3 = &["break-budget-unbound"];
    // The probe of the image runs the starvation phase of that service alone.
    programs[5].3 = match at {
        1 => &["break-only-ramfs"],
        2 => &["break-only-pipe"],
        _ => &["break-only-tty"],
    };
    programs
}
const SERVICE_BUDGET_RAMFS_UNBOUND: [ImageProgram; 6] = service_budget_unbound(1);
/// The image with init's replies to HEARTBEATs slowed (`service-budget breaks`).
const SERVICE_BUDGET_BEAT_SPIN: [ImageProgram; 6] = {
    let mut programs = SERVICE_BUDGET_PROGRAMS;
    programs[0].3 = &["table-service-budget", "break-beat-spin"];
    programs
};
/// The image with a thread above the victim that no counter covers (`service-budget breaks`).
const SERVICE_BUDGET_UNCOUNTED: [ImageProgram; 6] = {
    let mut programs = SERVICE_BUDGET_PROGRAMS;
    programs[5].3 = &["break-uncounted"];
    programs
};
const SERVICE_BUDGET_PIPE_UNBOUND: [ImageProgram; 6] = service_budget_unbound(2);
const SERVICE_BUDGET_TTY_UNBOUND: [ImageProgram; 6] = service_budget_unbound(3);
/// rtbench 2 (rtbench2.rs): the POSIX benchmark with the RAM files, the
/// process and clock services, the service of long operations (`svc`,
/// role `l`, under the name `uart`), the load, and the PL011's driver for
/// the console; the loader, which starts the benchmark's children from the
/// files of the image (5c); the pipe service and BusyBox, whose `ls` and
/// `cat` are the stages of S22 (5e).
const RTBENCH_POSIX_PROGRAMS: [ImageProgram; 15] = [
    ("init", "init", INIT_STACK_SIZE, &["table-rtbench-posix"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("tty", "tty", 32 * 1024, &[]),
    ("rtbench-load", "rtbench-load", CHILD_STACK_SIZE, &[]),
    ("rtbench-posix", "rtbench-posix", 64 * 1024, &[]),
    ("loader", "loader", 0, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    ("busybox-probe", "busybox-probe", 0, &["applets"]),
    ("busybox-dyn", "busybox-dyn", 0, &["dynamic"]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// rtbench 2 on Apple VZ: the Virtio console's driver for the console.
const RTBENCH_POSIX_VZ_PROGRAMS: [ImageProgram; 15] = [
    ("init", "init", INIT_STACK_SIZE, &["table-rtbench-posix-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("tty", "tty", 32 * 1024, &[]),
    ("rtbench-load", "rtbench-load", CHILD_STACK_SIZE, &[]),
    ("rtbench-posix", "rtbench-posix", 64 * 1024, &[]),
    ("loader", "loader", 0, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    ("busybox-probe", "busybox-probe", 0, &["applets"]),
    ("busybox-dyn", "busybox-dyn", 0, &["dynamic"]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const EXT4RO_PROGRAMS: [ImageProgram; 1] = [("init", "ext4ro-probe", INIT_STACK_SIZE, &[])];
const RAMFS_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-ramfs"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("ramfs-probe", "ramfs-probe", RAMFS_PROBE_STACK_SIZE, &[]),
];
const POSIX_FILES_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-files"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-files",
        "posix-procs",
        POSIX_STACK_SIZE,
        &["files", "names-loss"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const LOADER_ABORT_PROGRAMS: [ImageProgram; 8] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-posix-files", "loader-abort"],
    ),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &["auth-probe"]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-files",
        "posix-procs",
        POSIX_STACK_SIZE,
        &["loader-abort"],
    ),
    ("loader", "loader", 0, &["auth-probe"]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const IMAGE_GATES_PROGRAMS: [ImageProgram; 8] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-posix-files", "loader-abort"],
    ),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &["image-gates"]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["image-probe"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-files",
        "posix-procs",
        POSIX_STACK_SIZE,
        &["image-gates"],
    ),
    ("loader", "loader", 0, &["image-gates"]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const RAMFS_GC_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-files"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &["auth-probe", "steps"]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-files", "ramfs-gc", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const RAMFS_CLEANUP_PROGRAMS: [ImageProgram; 9] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-posix-files", "ramfs-cleanup"],
    ),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &["auth-probe"]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-files",
        "posix-procs",
        POSIX_STACK_SIZE,
        &["auth-probe"],
    ),
    ("ramfs-holder", "ramfs-holder", CHILD_STACK_SIZE, &[]),
    ("loader", "loader", 0, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_ABI_PROGRAMS: [ImageProgram; 9] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-abi"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-clock-peer", "posix-clock-peer", 32 * 1024, &[]),
    ("posix-abi-probe", "posix-abi-probe", POSIX_STACK_SIZE, &[]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The POSIX ABI image whose process service ends before it registers:
/// each POSIX process fails its load (`posix_orphans`).
const POSIX_ORPHAN_PROGRAMS: [ImageProgram; 9] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-abi"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["exit-early"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-clock-peer", "posix-clock-peer", 32 * 1024, &[]),
    ("posix-abi-probe", "posix-abi-probe", POSIX_STACK_SIZE, &[]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_THREAD_PROGRAMS: [ImageProgram; 9] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-abi"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["adoption-refusals"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-clock-peer", "posix-clock-peer", 32 * 1024, &[]),
    (
        "posix-abi-probe",
        "posix-thread-probe",
        POSIX_STACK_SIZE,
        &[],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// `POSIX_THREAD_PROGRAMS` with these features of the probe.
const fn thread_programs(features: &'static [&'static str]) -> [ImageProgram; 9] {
    let mut programs = POSIX_THREAD_PROGRAMS;
    programs[5].3 = features;
    programs
}
/// The two boots of the rounds of the probe of the threads.
const POSIX_THREAD_FIRST_PROGRAMS: [ImageProgram; 9] = thread_programs(&["rounds-first"]);
const POSIX_THREAD_REST_PROGRAMS: [ImageProgram; 9] = thread_programs(&["rounds-rest"]);
/// `POSIX_THREAD_PROGRAMS` with the break of the retry of the stats in the probe.
const POSIX_THREAD_STAT_BREAK_PROGRAMS: [ImageProgram; 9] =
    thread_programs(&["break-stat-limit-retry", "rounds-rest"]);
/// `POSIX_THREAD_PROGRAMS` with a break of the placement of threads in the probe.
const POSIX_THREAD_STAY_BREAK_PROGRAMS: [ImageProgram; 9] =
    thread_programs(&["break-threads-stay", "rounds-rest"]);
const POSIX_THREAD_TURNS_BREAK_PROGRAMS: [ImageProgram; 9] =
    thread_programs(&["break-realtime-turns", "rounds-rest"]);
/// `POSIX_THREAD_PROGRAMS` with one wait of the layer that forgets a handler which ran before it
/// blocked, and the case that must say so.
const POSIX_THREAD_HANDLER_BREAKS: [([ImageProgram; 9], &str, &str); 4] = [
    (
        posix_thread_break_programs(&["break-suspend-late-handled", "rounds-rest"]),
        "break-suspend-late-handled",
        "sigsuspend",
    ),
    (
        posix_thread_break_programs(&["break-sleep-late-handled", "rounds-rest"]),
        "break-sleep-late-handled",
        "a sleep",
    ),
    (
        posix_thread_break_programs(&["break-timerfd-late-restart", "rounds-rest"]),
        "break-timerfd-late-restart",
        "a read of a timerfd",
    ),
    (
        posix_thread_break_programs(&["break-signalfd-late-restart", "rounds-rest"]),
        "break-signalfd-late-restart",
        "a read of a signalfd",
    ),
];
/// The programs of the stats break with other features of the probe.
const fn posix_thread_break_programs(features: &'static [&'static str]) -> [ImageProgram; 9] {
    let mut programs = POSIX_THREAD_STAT_BREAK_PROGRAMS;
    programs[5].3 = features;
    programs
}
const POSIX_THREAD_LOCK_HOOK_PROGRAMS: [ImageProgram; 9] =
    posix_thread_break_programs(&["break-lock-hook"]);
const POSIX_THREAD_LOCK_WAIT_PROGRAMS: [ImageProgram; 9] =
    posix_thread_break_programs(&["break-lock-wait-spin", "rounds-rest"]);
const POSIX_CANCEL_INPUT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-probe",
        "posix-thread-probe",
        POSIX_STACK_SIZE,
        &["cancel-input"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The image of console-restart-vz: init watches the old DMA object of
/// the driver that ended (`dma-watch`).
const VZ_WATCH_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["vz", "dma-watch"]),
    (
        "virtio-console",
        "virtio-console",
        UART_STACK_SIZE,
        &["crash"],
    ),
    ("shell", "shell", SHELL_STACK_SIZE, &["log-burst"]),
];
/// The image of console-early-exit-vz: the first instance of the driver
/// ends after BAR 1, with decoding off (`exit-before-decoding`).
const VZ_EARLY_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["vz"]),
    (
        "virtio-console",
        "virtio-console",
        UART_STACK_SIZE,
        &["crash", "exit-before-decoding"],
    ),
    ("shell", "shell", SHELL_STACK_SIZE, &[]),
];
/// rtbench on Apple VZ: a client of init, beside the Virtio console's
/// driver, which shows its lines.
const RTBENCH_VZ_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-rtbench-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("rtbench", "rtbench", INIT_STACK_SIZE, &[]),
];
/// The POSIX images of Apple VZ: those of QEMU with init's VZ tables and
/// the Virtio console's driver in place of the PL011's.
const POSIX_VZ_CANCEL_INPUT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-probe",
        "posix-thread-probe",
        POSIX_STACK_SIZE,
        &["cancel-input"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_SHARED_PROGRAMS: [ImageProgram; 9] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-abi"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-clock-peer", "posix-clock-peer", 32 * 1024, &[]),
    (
        "posix-abi-probe",
        "posix-shared-probe",
        POSIX_STACK_SIZE,
        &[],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_TLS_PROGRAMS: [ImageProgram; 1] = [("init", "posix-tls-probe", INIT_STACK_SIZE, &[])];
const POSIX_INPUT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog"]),
    ("uart", "uart", SVC_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-probe",
        "posix-shared-probe",
        POSIX_STACK_SIZE,
        &["input-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_VZ_INPUT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-probe",
        "posix-shared-probe",
        POSIX_STACK_SIZE,
        &["input-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The probe of the terminal in C (tests/posix-tty, xtask posix-tty): the
/// console's driver, the terminal service, the RAM files, the pipes, the
/// process and clock services, the loader (the probe forks) and the probe.
const POSIX_TTY_PROGRAMS: [ImageProgram; 12] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-tty"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &["trust-probe"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["tty-probe"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("loader", "loader", 0, &[]),
    ("posix-tty", "posix-tty", POSIX_STACK_SIZE, &[]),
    ("posix-tty-suid", "posix-tty", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_TTY_STEPS_PROGRAMS: [ImageProgram; 12] = {
    let mut programs = POSIX_TTY_PROGRAMS;
    programs[1].3 = &["steps"];
    programs[2].3 = &["trust-probe", "steps"];
    programs[5].3 = &["tty-probe", "steps"];
    programs
};
/// Full terminal control steps with sixteen live POSIX clients over a PTY.
const POSIX_TTY_CONTROL_PROGRAMS: [ImageProgram; 12] = {
    let mut programs = POSIX_TTY_STEPS_PROGRAMS;
    programs[1].3 = &[];
    programs[2].3 = &["quiet-steps"];
    programs[5].3 = &[];
    programs[8].3 = &["quiet-control"];
    programs[9].3 = &["quiet-control"];
    programs
};
/// The same over the Virtio console's driver on Apple VZ (xtask
/// posix-tty-vz).
const POSIX_TTY_VZ_PROGRAMS: [ImageProgram; 12] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-tty-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &["trust-probe"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["tty-probe"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("loader", "loader", 0, &[]),
    ("posix-tty", "posix-tty", POSIX_STACK_SIZE, &[]),
    ("posix-tty-suid", "posix-tty", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_INTERRUPT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    (
        "posix-probe",
        "posix-shared-probe",
        POSIX_STACK_SIZE,
        &["interrupt-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_VZ_INTERRUPT_PROGRAMS: [ImageProgram; 8] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-dialog-vz"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    (
        "posix-probe",
        "posix-shared-probe",
        POSIX_STACK_SIZE,
        &["interrupt-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const POSIX_VZ_THREAD_PROGRAMS: [ImageProgram; 10] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-abi-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["adoption-refusals"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-clock-peer", "posix-clock-peer", 32 * 1024, &[]),
    (
        "posix-abi-probe",
        "posix-thread-probe",
        POSIX_STACK_SIZE,
        &[],
    ),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The first C program on relibc (5a′) and the services it needs.
const RELIBC_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-relibc"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("relibc-hello", "relibc-hello", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The probe of POSIX processes (5b) and the services it needs, the loader
/// and BusyBox with its applets, which the table of files names (5c): the
/// probe's children are files of it.
const POSIX_PROCS_PROGRAMS: [ImageProgram; 10] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-procs"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-procs",
        "posix-procs",
        POSIX_STACK_SIZE,
        &["pending-open", "names-probe"],
    ),
    // Pieces of 64 KiB: the probe's forks copy regions past one piece.
    (
        "loader",
        "loader",
        0,
        &["small-pieces", "fork-commit-fails"],
    ),
    ("busybox-probe", "busybox-probe", 0, &["dynamic"]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// Lifetime observations are enabled in the dedicated lock-probe images.
const POSIX_LIFETIMES_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[1].3 = &["lifetime-probe", "steps"];
    programs[3].3 = &["lifetime-probe"];
    programs[5].3 = &["lifetime-probe"];
    programs
};
const POSIX_LOCK_LIFECYCLE_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_LIFETIMES_PROGRAMS;
    programs[5].3 = &["lifetime-rules"];
    programs
};
const POSIX_LOCK_CORE_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_LIFETIMES_PROGRAMS;
    programs[5].3 = &["lock-core-probe"];
    programs
};
const POSIX_LOCK_PAGE_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_LIFETIMES_PROGRAMS;
    programs[5].3 = &["page-fragments"];
    programs
};
const POSIX_LOCK_FIFO_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_LIFETIMES_PROGRAMS;
    programs[5].3 = &["lock-fifo-full"];
    programs
};
const POSIX_LOCK_RING_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_LIFETIMES_PROGRAMS;
    programs[0].3 = &["table-posix-lock-ring"];
    programs
};
/// The probe of the shares of the process service (#354): the image of the
/// probe of POSIX processes with the table that gives the service a share
/// of 24 thread numbers (`table-posix-shares`) and the role `shares`.
const POSIX_SHARES_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[0].3 = &["table-posix-shares"];
    programs
};
const POSIX_SPAWN_CHURN_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["spawn-churn"];
    programs
};
const POSIX_MATH_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["math-probe"];
    programs
};
const POSIX_PARK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["park-probe"];
    programs
};
const POSIX_FIFO_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["fifo-probe"];
    programs
};
const POSIX_FIFO_STEPS_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_FIFO_PROGRAMS;
    // `fifo-steps` makes the probe wait idle for three seconds after its last check.
    programs[5].3 = &["fifo-probe", "fifo-steps"];
    programs[1].3 = &["steps", "audit-readout"];
    programs[2].3 = &["steps"];
    programs
};
const POSIX_SYNC_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = ("posix-procs", "posix-sync-probe", POSIX_STACK_SIZE, &[]);
    programs
};
const POSIX_RESOURCES_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = (
        "posix-procs",
        "posix-resources-probe",
        POSIX_STACK_SIZE,
        &[],
    );
    programs
};
const POSIX_MAP_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = ("posix-procs", "posix-map-probe", POSIX_STACK_SIZE, &[]);
    programs
};
/// The probe of the big room (`posix-map big`): init's table gives the probe
/// a quota above 64 MiB (`table-posix-map-big`).
const POSIX_MAP_BIG_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_MAP_PROGRAMS;
    programs[0] = ("init", "init", INIT_STACK_SIZE, &["table-posix-map-big"]);
    programs
};
/// The probe of dynamic programs on libc.so (tests/posix-so): the image of the
/// probe of POSIX processes with the library and the dynamic programs in its
/// table of files (rootfs.rs, `shared_files`) and the probe as its program.
const POSIX_SO_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = (
        "posix-procs",
        "posix-so-probe",
        POSIX_STACK_SIZE,
        &["procfs"],
    );
    programs[6].3 = &["small-pieces", "stack-depth"];
    programs
};
/// The probe of dynamic programs with the steps of the loader (under -icount):
/// `cargo xtask posix-so steps`.
const POSIX_SO_STEPS_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_SO_PROGRAMS;
    programs[6].3 = &["small-pieces", "stack-depth", "steps"];
    programs
};
/// The probe of dynamic programs with a loader that places libc.so's TLS as if
/// the program had none: `cargo xtask posix-so tls-break`.
const POSIX_SO_TLS_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_SO_PROGRAMS;
    programs[6].3 = &["small-pieces", "stack-depth", "break-tls-library-base"];
    programs
};
const POSIX_NAMES_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[1].3 = &["signal-probe"];
    // /proc in the layer: the probe opens its files and directories.
    programs[5].3 = &["pending-open", "names-probe", "procfs"];
    programs
};
/// `posix-procs kept-break`: the process service keeps one handle of each child's process.
const POSIX_KEPT_CHILD_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_NAMES_PROGRAMS;
    programs[3].3 = &["break-child-kept"];
    programs
};
/// `posix-procs free`: the record with level 32, ceiling 33 and `free` 30, and the same on a
/// process service that passes no `free` to what it makes (`break-child-free`).
const POSIX_FREE_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[0].3 = &["table-posix-procs", "procs-free"];
    programs
};
const POSIX_FREE_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_FREE_PROGRAMS;
    programs[3].3 = &["break-child-free"];
    programs
};
/// `posix-procs fork-stop-break`: the stop of a fork reads a thread before it asks for the
/// thread's entry.
const POSIX_FORK_STOP_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["pending-open", "names-probe", "break-fork-late-ask"];
    programs
};
/// `posix-procs deferred-stop-break`: a delivery outside an entry that sends
/// with the entries deferred.
const POSIX_DEFERRED_STOP_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["pending-open", "names-probe", "break-delivery-send-defers"];
    programs
};
/// `posix-procs fork-lock-break`: a call on a file lock runs outside a section of the layer.
const POSIX_FORK_LOCK_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["pending-open", "names-probe", "break-fork-lock-call"];
    programs
};
/// `posix-procs clock-break`: the work of the stage accounts reads a process clock that
/// stands still.
const POSIX_CLOCK_BREAK_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5].3 = &["pending-open", "names-probe", "clock-stands"];
    programs
};
const POSIX_NATIVE_SCOPE_PROGRAMS: [ImageProgram; 11] = {
    let mut programs = [POSIX_PROCS_PROGRAMS[0]; 11];
    let mut index = 0;
    while index < POSIX_PROCS_PROGRAMS.len() {
        programs[index] = POSIX_PROCS_PROGRAMS[index];
        index += 1;
    }
    programs[5].3 = &["pending-open", "native-scopes-launcher"];
    programs[10] = (
        "posix-thread-probe",
        "posix-thread-probe",
        POSIX_STACK_SIZE,
        &[],
    );
    programs
};

const POSIX_VZ_NATIVE_SCOPE_PROGRAMS: [ImageProgram; 12] = {
    let mut programs = [POSIX_NATIVE_SCOPE_PROGRAMS[0]; 12];
    let mut index = 0;
    while index < POSIX_NATIVE_SCOPE_PROGRAMS.len() {
        programs[index] = POSIX_NATIVE_SCOPE_PROGRAMS[index];
        index += 1;
    }
    programs[0].3 = &["table-posix-native-vz"];
    programs[11] = ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]);
    programs
};

/// The probe of the longest step of the process service (xtask
/// process-steps): the probe in its steps mode, and the process service
/// that prints each new longest step.
const POSIX_STEPS_PROGRAMS: [ImageProgram; 9] = [
    (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-posix-steps", "steps"],
    ),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &["steps"]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &["steps"]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &["steps"],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "posix-procs",
        "posix-procs",
        POSIX_STACK_SIZE,
        &[
            "change-steps",
            "fifo-steps",
            "procfs",
            "priority-steps",
            "share-steps",
        ],
    ),
    ("loader", "loader", 0, &["steps", "stack-depth"]),
    ("virtio-rng", "virtio-rng", 32 * 1024, &["steps"]),
    ("entropy", "entropy", 32 * 1024, &["steps"]),
];
/// The same image with the heartbeats of its services on one grid (init's
/// feature `steps-grid`): the worst phase of their wait for init
/// (`process-steps grid`).
const POSIX_STEPS_GRID_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = POSIX_STEPS_PROGRAMS;
    programs[0] = (
        "init",
        "init",
        INIT_STACK_SIZE,
        &["table-posix-steps", "steps-grid"],
    );
    programs
};
/// The threads of relibc (5a′) and the services they need.
const RELIBC_THREADS_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-relibc-threads"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("relibc-threads", "relibc-threads", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The same with the layer's `start` waiting for the new thread
/// (`relibc-threads break-create-waits-child`).
const RELIBC_THREADS_BREAK_PROGRAMS: [ImageProgram; 7] = {
    let mut programs = RELIBC_THREADS_PROGRAMS;
    programs[4].3 = &["break-create-waits-child"];
    programs
};
/// The image of the sporadic server probe (tests/sporadic): that of the probe
/// of POSIX processes (the loader, for `fork`) with the probe as its program,
/// which the same table of init starts under the same name.
const SPORADIC_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = ("posix-procs", "sporadic-probe", POSIX_STACK_SIZE, &[]);
    programs
};
/// The image of the probe of a control loop beside ordinary work
/// (tests/sched-recipe): that of the sporadic probe with this program.
const SCHED_RECIPE_PROGRAMS: [ImageProgram; 10] = {
    let mut programs = POSIX_PROCS_PROGRAMS;
    programs[5] = ("posix-procs", "sched-recipe", POSIX_STACK_SIZE, &[]);
    programs
};
/// The image of the core file probe (tests/core-probe): the services of the
/// probe of POSIX processes and the loader, for `fork`, with the probe under
/// the name of its program.
const CORE_PROGRAMS: [ImageProgram; 9] = [
    ("init", "init", INIT_STACK_SIZE, &["table-posix-procs"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("posix-procs", "core-probe", POSIX_STACK_SIZE, &[]),
    ("loader", "loader", 0, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The same with a core of the thread that died alone (`core-probe breaks`).
const CORE_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-one-thread"];
    programs
};
/// The same with a core of a process that changed its user.
const CORE_CREDENTIALS_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-credentials"];
    programs
};
/// A dumper with no channel and timer that does not wait for the others.
const CORE_NO_WAIT_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-no-wait"];
    programs
};
/// An exec that looks for a dump before its scan of the threads.
const CORE_STOP_SCAN_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-stop-scan"];
    programs
};
/// A dumper that asks for the stop of the process once.
const CORE_STOP_RETRY_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-stop-retry"];
    programs
};
/// A parked thread that publishes no context.
const CORE_PARK_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-core-park-unpublished"];
    programs
};
/// A delivery that builds the context of SA_SIGINFO in its own frame.
const CORE_SIGINFO_INLINE_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-siginfo-inline"];
    programs
};
/// A delivery that looks at what is left of the alternate stack too late.
const CORE_ALTSTACK_BREAK_PROGRAMS: [ImageProgram; 9] = {
    let mut programs = CORE_PROGRAMS;
    programs[5].3 = &["break-altstack-unchecked"];
    programs
};
/// The probe with /data: the image of the data file service.
const CORE_DATA_PROGRAMS: [ImageProgram; 11] = {
    let mut programs = data_posix::PROGRAMS;
    programs[8].1 = "core-probe";
    programs[8].3 = &["data"];
    programs
};
const BUSYBOX_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-busybox"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("busybox-probe", "busybox-probe", POSIX_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const ASH_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-busybox"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "busybox-probe",
        "busybox-probe",
        POSIX_STACK_SIZE,
        &["ash-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// The programs of the shell image besides those of its packages: the
/// services that start before the packages' programs.
const SHELL_SERVICES: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-busybox-dialog"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    ("loader", "loader", 0, &[]),
];
/// The services after the programs of the packages.
const SHELL_SERVICES_LAST: [ImageProgram; 4] = [
    // The program init starts for the dialog; BusyBox is the file it spawns.
    (
        "ash-launcher",
        "ash-launcher",
        POSIX_STACK_SIZE,
        &["interactive"],
    ),
    ("tty", "tty", TTY_STACK_SIZE, &[]),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
/// How the program a package names (`program` in packages/<name>.toml) is
/// built for the image: its stack and the features of its crate. The
/// programs of stack 0 go into the image as their ELF files alone, which the
/// process service starts from the RAM files; init starts the launcher
/// (`ash-launcher`), which spawns BusyBox from its file.
const PACKAGE_PROGRAMS: [ImageProgram; 15] = [
    (
        "busybox-probe",
        "busybox-probe",
        0,
        &["dynamic", "utilities"],
    ),
    ("bash", "bash", 0, &["dynamic"]),
    ("htop", "htop", 0, &["dynamic"]),
    ("nano", "nano", 0, &["dynamic"]),
    ("ncdu", "ncdu", 0, &["dynamic"]),
    ("doom", "doom", 0, &["dynamic"]),
    ("openssl", "openssl", 0, &["dynamic"]),
    ("curl", "curl", 0, &["dynamic"]),
    ("dropbear", "dropbear", 0, &["dynamic"]),
    ("sftp-server", "sftp-server", 0, &["dynamic"]),
    // The set-user-ID programs: `su` and `passwd` (a BusyBox of its own) and OpenDoas.
    ("busybox-suid", "busybox-suid", 0, &["dynamic"]),
    ("doas", "doas", 0, &["dynamic"]),
    ("nginx", "nginx", 0, &["dynamic"]),
    ("nginx-fast", "nginx-fast", 0, &["dynamic"]),
    // A static program on relibc (apps/lvgl-demo): its 256 KiB stack is the
    // PT_GNU_STACK its build script asks for, and its build script runs the
    // scripts of LVGL and FreeType.
    ("lvgl-demo", "lvgl-demo", 0, &[]),
];
/// The static package programs: those of PACKAGE_PROGRAMS without the feature
/// `dynamic`, which their own crate's build links with relibc's `libc.a`
/// (no `DT_NEEDED`, no interpreter, no undefined name), with the size of the
/// `PT_GNU_STACK` that crate's build script asks for (the stack of a program
/// started from its file). The checks of a dynamic program (the needed
/// libraries, the symbol versions against libc.so) do not apply to them, and
/// these (`check_static_elf`) do.
const STATIC_PROGRAMS: [(&str, u32); 1] = [("lvgl-demo", 256 * 1024)];

/// The stack a static package program's build asks for, or `None` for a
/// program that is not static.
fn static_stack(program: &str) -> Option<u32> {
    STATIC_PROGRAMS.iter().find(|p| p.0 == program).map(|p| p.1)
}

/// The dialog: BusyBox's launcher mode starts `/bin/ash` from its file
/// through the process service and the loader, the way every child starts
/// (5d); the files of /bin are BusyBox's applets build. The programs are
/// the services and those of the packages of the shell image
/// (packages/*.toml): the base set and the add-ons.
fn shell_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(shell_program_list)
}

fn shell_program_list() -> Vec<ImageProgram> {
    let packages = packages::of_image("boot-ash-dialog.img")
        .unwrap_or_else(|e| panic!("the shell image: {e}"));
    let mut programs = SHELL_SERVICES.to_vec();
    programs.extend(package_programs(&packages));
    programs.extend(SHELL_SERVICES_LAST);
    programs
}

/// The programs of the image of the try-out on QEMU (init's table `table-aws-qemu`): those of the
/// shell on EC2 and the driver of the Virtio RNG, which the entropy service of QEMU's machine
/// reads where EC2's has the boot seed.
pub(crate) fn aws_qemu_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| aws_qemu_program_list(layered_root(), layer_time()))
}

/// The list of `aws_qemu_programs` for the layered root (`layered`) and the measurement of it
/// (`timed`): the choice is a parameter, so that a probe that boots both kinds of image
/// (`net-try`) holds both lists in one process and sets no variable of the environment.
pub(crate) fn aws_qemu_program_list(layered: bool, timed: bool) -> Vec<ImageProgram> {
    let mut programs = aws_program_list(layered, timed);
    programs[0].3 = if layered {
        &["table-aws-qemu", "layered-root"]
    } else {
        &["table-aws-qemu"]
    };
    programs.extend(SHELL_SERVICES_LAST.iter().filter(|p| p.0 == "virtio-rng"));
    with_all_cpus(&mut programs);
    console_feed(&mut programs);
    if aws_otel::requested() {
        aws_otel::add(&mut programs);
    }
    programs
}

/// Whether the shell images are built with the layer service: init gets its feature `layered-root`
/// (the tables with `layerd` and the launcher that waits for it) and the list has the program
/// `layerd`. On by default; `STAFETO_LAYERED_ROOT=0` builds the plain images.
/// `libc.so` and the packaged programs are built with the feature `layer` of `posix-crt` whatever the
/// image (`tools/layer-features.txt`): in an image with no layer service their first path learns it
/// at once (ABSENT of the process service). An image that has the layer service checks that every
/// POSIX program has the mark of the layer client (`layer_client::check`).
pub(crate) fn layered_root() -> bool {
    match parse_layered_root(std::env::var("STAFETO_LAYERED_ROOT").ok().as_deref()) {
        Ok(layered) => layered,
        Err(e) => panic!("{e}"),
    }
}

/// The value of STAFETO_LAYERED_ROOT: unset and "1" are the layered images, "0" the plain ones
/// and nothing else is a value.
fn parse_layered_root(value: Option<&str>) -> Result<bool, String> {
    match value {
        None | Some("1") => Ok(true),
        Some("0") => Ok(false),
        Some(other) => Err(format!(
            "STAFETO_LAYERED_ROOT={other:?}: the values are \"1\" (the layered root, the default) and \"0\" (the plain image)"
        )),
    }
}

/// Whether STAFETO_LAYERED_ROOT asks for the plain images in so many words (the value "0").
fn plain_requested() -> bool {
    !layered_root()
}

/// Fails unless the boot image at `path` is layered as `layered` says: with the program `layerd`
/// and an `init` built with the feature `layered-root` (it carries `table::LAYERED_ROOT_MARK`), or
/// with neither. A shipped image is layered unless the plain image was asked for with
/// STAFETO_LAYERED_ROOT=0.
fn image_layering(path: &Path, layered: bool) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    layering_of(&bytes, &path.display().to_string(), layered)
}

/// `image_layering` on the bytes of the image `name`.
fn layering_of(bytes: &[u8], name: &str, layered: bool) -> Result<(), String> {
    let image = bootimg::BootImage::parse(bytes).map_err(|e| format!("{name}: {e}"))?;
    let has_layerd = image.files().any(|f| f.name == "layerd");
    let init = image
        .files()
        .find(|f| f.name == "init")
        .ok_or_else(|| format!("{name}: no program init"))?;
    let mark = b"stafeto-layered-root";
    let init_layered = init.data.windows(mark.len()).any(|w| w == mark);
    if has_layerd == layered && init_layered == layered {
        return Ok(());
    }
    let word = |b: bool| if b { "has" } else { "lacks" };
    Err(format!(
        "{name}: the image is {} but has to be {}: it {} the program layerd and its init {} the feature layered-root (STAFETO_LAYERED_ROOT=0 asks for the plain image, \"1\" or no value for the layered one)",
        if layered { "plain" } else { "layered" },
        if layered { "layered" } else { "plain" },
        word(has_layerd),
        word(init_layered),
    ))
}

/// Whether the image of the shell on EC2 and its QEMU twin carry the measurement of the layered root
/// (`cargo xtask aws image --layered`): the program `layer-time`, the lower files it copies up
/// (`rootfs::layer_time_files`) and the script `/etc/rc.d/layer-time` that runs it from the boot
/// script once the layer service is ready (the launcher waits for it). It needs `layered_root`.
pub(crate) fn layer_time() -> bool {
    layered_root() && std::env::var("STAFETO_LAYER_TIME").as_deref() == Ok("1")
}

/// Whether the measurement carries the large layered volume and the part of the script that ends
/// the data file service and times the next change (`aws image --layered --big-volume`,
/// `cargo xtask layer-time big`). It needs the measurement.
pub(crate) fn layer_big() -> bool {
    layer_time() && std::env::var("STAFETO_LAYER_FILL").as_deref() == Ok("1")
}

/// Whether the image of EC2 is the one of the measurement of where the CPU time of a request goes
/// (`cargo xtask aws image --cost`): init prints the CPU time of the records (its feature `cost`)
/// and the network service counts and times its passes (its feature `profile`). Only that image
/// has them; a test keeps them out of the others.
pub(crate) fn cost_requested() -> bool {
    std::env::var("STAFETO_COST").as_deref() == Ok("1")
}

/// Whether the image of EC2 asks for large frames (`jumbo 1` in its `netd.conf`):
/// `aws image --cost` and `--profile` set `STAFETO_JUMBO=1`, the images of the measurement of
/// the plan of parity (step 4); the others keep the MTU of 1 500.
pub(crate) fn jumbo_requested() -> bool {
    std::env::var("STAFETO_JUMBO").as_deref() == Ok("1")
}

/// Whether the image of EC2 is the one of the wake-up latency measurement (`cargo xtask aws image
/// --wake`): the program `wake-latency` replaces the power button's service, and init has no report
/// of the CPU time.
pub(crate) fn wake_requested() -> bool {
    std::env::var("STAFETO_WAKE").as_deref() == Ok("1")
}

/// Whether the image of EC2 is the one of the profile of the program counter (`cargo xtask aws
/// image --profile`): the kernel with the sampler, the capture program replacing the power
/// button's service, and the report of the CPU time (`cost_requested`) with the serial of each
/// record's process.
pub(crate) fn profile_requested() -> bool {
    std::env::var("STAFETO_PROFILE").as_deref() == Ok("1")
}

/// Whether the image of EC2 is the one of the counters of `OBJ` under load (`cargo xtask aws image
/// --obj-watch`): the kernel with `smp-measure` and the program that has it print its counts
/// (tests/obj-watch) in the place of the power button's service.
pub(crate) fn obj_watch_requested() -> bool {
    std::env::var("STAFETO_OBJ_WATCH").as_deref() == Ok("1")
}

/// Whether the image of EC2 is the one of the runs on 1 to 8 cores (`cargo xtask aws image
/// --all-cpus`, stafeto#1283): the places of nginx-fast's workers for 8 CPUs (init's feature
/// `all-cpus`).
pub(crate) fn all_cpus_requested() -> bool {
    std::env::var("STAFETO_ALL_CPUS").as_deref() == Ok("1")
}

/// Init, the first of `programs`, with its feature `all-cpus` when the image asks for it.
fn with_all_cpus(programs: &mut [ImageProgram]) {
    if all_cpus_requested() {
        let mut features = programs[0].3.to_vec();
        features.push("all-cpus");
        programs[0].3 = features.leak();
    }
}

/// The programs of the shell on EC2 (init's table `table-aws`): the shell
/// image's services and BusyBox, with init's table for the 16550 of the
/// SPCR and no entropy service.
fn aws_programs() -> &'static [ImageProgram] {
    static LIST: std::sync::OnceLock<Vec<ImageProgram>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| aws_program_list(layered_root(), layer_time()))
}

/// The features of the layer service in the image of the measurement (`cargo xtask aws image
/// --layered`): the end of the service on an OPEN of `/.die` and the lines of the commits.
const LAYERD_TIMED_FEATURES: [&str; 2] = ["probe-restart", "hold-lines"];

/// The list of `aws_programs` for the layered root (`layered`: the layer service and init's feature
/// `layered-root`) and the measurement of it (`timed`: the program `layer-time`). The choice is a
/// parameter so that a test can hold both lists in one process.
fn aws_program_list(layered: bool, timed: bool) -> Vec<ImageProgram> {
    {
        let timeline = std::env::var("STAFETO_TIMELINE").as_deref() == Ok("1");
        let packages =
            packages::of_image("boot-aws.img").unwrap_or_else(|e| panic!("the image of EC2: {e}"));
        let mut programs = SHELL_SERVICES.to_vec();
        programs[0] = (
            "init",
            "init",
            INIT_STACK_SIZE,
            match (layered, cost_requested(), profile_requested()) {
                (true, _, _) if wake_requested() => &["table-aws", "layered-root", "wake-latency"],
                (true, _, _) if timeline => {
                    &["table-aws", "layered-root", "pc-capture", "timeline"]
                }
                (true, _, true) => &["table-aws", "layered-root", "pc-capture"],
                (true, true, false) if obj_watch_requested() => {
                    &["table-aws", "layered-root", "cost", "obj-watch"]
                }
                (true, false, false) if obj_watch_requested() => {
                    &["table-aws", "layered-root", "obj-watch"]
                }
                (false, _, true) => panic!("the image of the profile has the layered root"),
                (true, true, false) => &["table-aws", "layered-root", "cost"],
                (true, false, false) => &["table-aws", "layered-root"],
                (false, true, false) => &["table-aws", "cost"],
                (false, false, false) => &["table-aws"],
            },
        );
        with_all_cpus(&mut programs);
        programs.extend(package_programs(&packages));
        programs.extend(SHELL_SERVICES_LAST.iter().take(2));
        // The entropy service seeds from the boot page (init's `entropy::SEED_TABLE`);
        // EC2 has no Virtio RNG, so `virtio-rng` stays out.
        programs.extend(SHELL_SERVICES_LAST.iter().filter(|p| p.0 == "entropy"));
        // The package service with its store in memory (init's records `blk` and `pkgd`):
        // the memory disk, `pkgd` and the tool `/bin/pkg`, started from its file.
        programs.push(("mem-blk", "mem-blk", blk_probe::BLK_STACK_SIZE, &[]));
        programs.push(("pkgd", "pkgd", store_probe::PKGD_STACK_SIZE, &[]));
        programs.push(("pkg", "pkg", 0, &[]));
        programs.push(("layer", "layer", 0, &[]));
        // The data volume (init's records `datadisk`, `datafs` and `datakey`): the NVMe disk
        // service built with no feature (the test `no_shipped_image_builds_nvme_blk_with_a_crash_or_a_break_feature` keeps it so), the
        // data file service and the host key service.
        programs.push(("nvme-blk", "nvme-blk", blk_probe::BLK_STACK_SIZE, &[]));
        // The measurement tells how long a job of the data file service ran and how long its
        // worker took to wake (feature `wake-stats`); no other image has the feature.
        programs.push((
            "datafsd",
            "datafsd",
            32 * 1024,
            if timed && layered {
                &["wake-stats", "probe-restart"]
            } else {
                &[]
            },
        ));
        // The measurement of the layered root rolls back, ends the layer service and tells the hold
        // of its lock: its image alone has the features `probe-restart` and `hold-lines` of the
        // service and the program `layer-names` that sends the long requests (the test
        // `the_features_and_the_program_of_the_measurement_stay_out_of_other_images`).
        if layered {
            programs.push((
                "layerd",
                "layerd",
                LAYERD_STACK_SIZE,
                if timed { &LAYERD_TIMED_FEATURES } else { &[] },
            ));
        }
        if layered && timed {
            programs.push(("layer-time", "layer-time", POSIX_STACK_SIZE, &[]));
            programs.push(("layer-names", "layer-names", POSIX_STACK_SIZE, &[]));
        }
        programs.push(("datakey", "datakey", 128 * 1024, &[]));
        programs.push(CWRELAY_PROGRAM);
        console_feed(&mut programs);
        // The service of the power button (init's record `power`): the PL061 pin the EC2
        // button is wired to asks init to stop the system.
        // The image of the profile has the capture of the sampler in its place.
        if timeline {
            let capture: &'static [&str] =
                if std::env::var("STAFETO_TIMELINE_TAIL").as_deref() == Ok("1") {
                    &["tail-record"]
                } else {
                    &["timeline"]
                };
            programs.push(("pc-capture", "pc-capture", SVC_STACK_SIZE, capture));
        } else if wake_requested() {
            // The record of init's table is named `pc-capture` and runs the program of this name.
            programs.push(("pc-capture", "wake-latency", SVC_STACK_SIZE, &[]));
        } else if profile_requested() {
            programs.push(("pc-capture", "pc-capture", SVC_STACK_SIZE, &[]));
        } else if obj_watch_requested() {
            programs.push(("obj-watch", "obj-watch", SVC_STACK_SIZE, &[]));
        } else {
            programs.push(("power", "power", 32 * 1024, &[]));
        }
        // The network service with the ENA of the instance (init's record `net`).
        // `STAFETO_ENA_BREAK` builds the one that holds the head of the event
        // queue on purpose (`aws image --ena-break-aenq`).
        let break_aenq: &'static [&'static str] = match std::env::var("STAFETO_ENA_BREAK")
            .as_deref()
        {
            Ok("exit") => &["ena-break-exit"],
            Ok("1") => &["ena-break-aenq"],
            Ok(other) => panic!(
                "STAFETO_ENA_BREAK={other:?}: the values are \"1\" (the event head is held) and \"exit\" (the service exits once)"
            ),
            Err(_) => &[],
        };
        let net_features: &'static [&'static str] = if timeline {
            if std::env::var("STAFETO_TIMELINE_TAIL").as_deref() == Ok("1") {
                &["timeline", "timeline-tail"]
            } else {
                &["timeline"]
            }
        } else if cost_requested() || profile_requested() {
            &["profile"]
        } else if std::env::var("STAFETO_IDLE_BREAK").as_deref() == Ok("1") {
            &["break-idle-no-fence"]
        } else {
            break_aenq
        };
        // The images that write `zcpad` or `pairbells` into netd.conf need the service that
        // knows them (`aws_netd_conf`): any other would measure nothing and say so only in its log.
        let experiments = ["STAFETO_ZC_PAD", "STAFETO_PAIR_BELLS"]
            .iter()
            .any(|name| std::env::var(name).as_deref() == Ok("1"));
        let net_features: &'static [&'static str] = if experiments {
            assert_eq!(
                net_features,
                ["profile"],
                "zcpad and pairbells belong to the image of the cost measurement"
            );
            &["profile", "tx-experiments"]
        } else {
            net_features
        };
        programs.push(("netd", "netd", net::NETD_STACK_SIZE, net_features));
        if aws_otel::requested() {
            aws_otel::add(&mut programs);
        }
        if debug_image::ec2_requested() {
            programs = debug_image::ec2(&programs);
        }
        programs
    }
}

/// The boot image of the shell on EC2.
pub(crate) fn aws_boot_image() -> Result<PathBuf, String> {
    relibc()?;
    for package in packages::buildable(packages::of_image("boot-aws.img")?, |_| true) {
        package_script(&package)?;
    }
    let path = build_boot_image("boot-aws.img", aws_programs(), BOOT_PROFILE)?;
    image_has_ena_notice(&path)?;
    image_layering(&path, !plain_requested())?;
    Ok(path)
}

/// Fails unless the boot image at `path` names the build `name` in `uname`: at least one of its
/// programs holds `uname`, and each one that does says `name`.
pub(crate) fn image_has_build_name(path: &Path, name: &str) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut found = 0;
    for (at, _) in bytes
        .windows(BUILD_MARK.len())
        .enumerate()
        .filter(|(_, w)| *w == BUILD_MARK)
    {
        let rest = &bytes[at + BUILD_MARK.len()..];
        let said = rest.split(|&b| b == 0).next().unwrap_or(rest);
        if said != name.as_bytes() {
            return Err(format!(
                "{}: a program of the image says build {:?} in uname, the release is {name:?} \
                 (STAFETO_COMMIT was not set when it was built)",
                path.display(),
                String::from_utf8_lossy(&said[..said.len().min(64)])
            ));
        }
        found += 1;
    }
    if found == 0 {
        return Err(format!(
            "{}: no program of the image names its build for uname",
            path.display()
        ));
    }
    Ok(())
}

/// What stands before the build name of `uname` in a program (lib/posix-platform/src/files.rs).
const BUILD_MARK: &[u8] = b"stafeto-build=";

/// `cargo xtask aws-layered-check --stage-disks`: the disks of the release of EC2. The commit is
/// set before the first build, since libc.so and the programs take the build name of `uname`
/// from it.
fn aws_release_disks() -> Result<(), String> {
    pkg::export_commit()?;
    aws_layered_check()?;
    aws::stage_disks()
}

/// `cargo xtask aws-layered-check`: the check of `aws_boot_image`, which the release runs.
fn aws_layered_check() -> Result<(), String> {
    release_programs_check(aws_programs())?;
    let path = aws_boot_image()?;
    println!(
        "aws-layered-check: {} is {}",
        path.display(),
        if plain_requested() {
            "plain, as asked"
        } else {
            "layered"
        }
    );
    Ok(())
}

/// The part `n` of `debug-probe`, as `ci` runs it.
fn debug_part(n: usize) -> Result<(), String> {
    debug_probe::command(&[debug_probe::PARTS[n].to_owned()])
}

fn release_programs_check(programs: &[ImageProgram]) -> Result<(), String> {
    if programs.iter().any(|(_, pkg, _, features)| {
        *pkg == "pc-capture"
            || *pkg == "obj-watch"
            || features.contains(&"obj-watch")
            || *pkg == "wake-latency"
            || features.contains(&"wake-latency")
            || features.contains(&"timeline")
            || features.contains(&"timeline-tail")
            || features.contains(&"pc-capture")
            || features.contains(&"all-cpus")
            || features.contains(&"break-idle-no-fence")
            || features.contains(&"demand-record")
            || features.contains(&"break-demand-ring-small")
    }) {
        return Err("bench capture images are private; release refused".into());
    }
    Ok(())
}

/// Fails unless the boot image at `path` carries the notice of the ENA driver
/// as a file and in its table of files under `rootfs::ENA_NOTICE`.
fn image_has_ena_notice(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image =
        bootimg::BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let notice = include_bytes!("../../lib/ena/NOTICE");
    let table = image
        .files()
        .find(|f| f.name == "rootfs")
        .ok_or_else(|| format!("{}: no table of files", path.display()))?;
    let table = bootimg::rootfs::Rootfs::parse(table.data, image.count())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let held = table
        .find(rootfs::ENA_NOTICE)
        .and_then(|n| image.file_at(table.entry(n as u32).file))
        .is_some_and(|f| f.data == notice.as_slice());
    if !held {
        return Err(format!(
            "{} carries no {} with the text of lib/ena/NOTICE",
            path.display(),
            rootfs::ENA_NOTICE
        ));
    }
    Ok(())
}

/// The builds of the programs that `packages` name (PACKAGE_PROGRAMS).
fn package_programs(packages: &[packages::Package]) -> Vec<ImageProgram> {
    packages
        .iter()
        .filter_map(|p| p.program.as_deref())
        .map(|program| {
            *PACKAGE_PROGRAMS
                .iter()
                .find(|p| p.0 == program)
                .unwrap_or_else(|| panic!("no build of the program {program} (PACKAGE_PROGRAMS)"))
        })
        .collect()
}
/// The probe of the terminal service (xtask tty): the PL011's driver, the
/// service, which prints each new longest step, and the probe.
const TTY_PROGRAMS: [ImageProgram; 4] = [
    ("init", "init", INIT_STACK_SIZE, &["table-tty"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &[]),
    ("tty-probe", "tty-probe", SVC_STACK_SIZE, &[]),
];
/// The measure of the service's steps (xtask tty, under -icount): the
/// service prints each new longest step, the probe drives it, and its
/// program is the quiet driver too.
const TTY_STEPS_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-tty-steps"]),
    ("tty", "tty", TTY_STACK_SIZE, &["steps"]),
    // The chain of 255 clones and the replies asked of it need more than
    // the 16 KB of the other probes.
    ("tty-probe", "tty-probe", 2 * SVC_STACK_SIZE, &[]),
];
/// The same over the Virtio console's driver on Apple VZ (xtask tty-vz).
const TTY_VZ_PROGRAMS: [ImageProgram; 4] = [
    ("init", "init", INIT_STACK_SIZE, &["table-tty-vz"]),
    ("virtio-console", "virtio-console", UART_STACK_SIZE, &[]),
    ("tty", "tty", TTY_STACK_SIZE, &[]),
    ("tty-probe", "tty-probe", SVC_STACK_SIZE, &[]),
];
const LS_PROGRAMS: [ImageProgram; 7] = [
    ("init", "init", INIT_STACK_SIZE, &["table-busybox"]),
    ("ramfs", "ramfs", RAMFS_STACK_SIZE, &[]),
    (
        "posix-process-service",
        "posix-process-service",
        64 * 1024,
        &[],
    ),
    ("posix-clock-service", "posix-clock-service", 64 * 1024, &[]),
    (
        "busybox-probe",
        "busybox-probe",
        POSIX_STACK_SIZE,
        &["ls-probe"],
    ),
    ("virtio-rng", "virtio-rng", entropy::RNG_STACK_SIZE, &[]),
    ("entropy", "entropy", entropy::ENTROPY_STACK_SIZE, &[]),
];
const TEST_PROGRAMS: [ImageProgram; 2] = [
    ("init", "test-init", INIT_STACK_SIZE, &[]),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];
/// The test init with a break of its own: the time of the notify read after the thread is back in
/// receive (`smp_test_breaks`).
const TEST_HANG_PROGRAMS: [ImageProgram; 2] = [
    ("init", "test-init", INIT_STACK_SIZE, &["break-test-hang"]),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];
const TEST_PLACE_LATE_PROGRAMS: [ImageProgram; 2] = [
    (
        "init",
        "test-init",
        INIT_STACK_SIZE,
        &["break-place-sent-late"],
    ),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];
/// The test init with the timer of a wait channel at the level of its receiver.
const TEST_TIMER_LOW_PROGRAMS: [ImageProgram; 2] = [
    ("init", "test-init", INIT_STACK_SIZE, &["break-timer-low"]),
    ("child", "test-child", CHILD_STACK_SIZE, &[]),
];
const SVC_PROGRAMS: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-test"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const CYCLE_PROGRAMS: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-cycle"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
const CEILING_PROGRAMS: [ImageProgram; 2] = [
    ("init", "init", INIT_STACK_SIZE, &["table-ceiling"]),
    ("svc", "test-svc", SVC_STACK_SIZE, &[]),
];
/// The images of the probes of init's end (spec 7.9): init exits at once
/// with abi::INIT_END_OFF or abi::INIT_END_RESET.
const END_OFF_PROGRAMS: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["end-off"])];
const END_RESET_PROGRAMS: [ImageProgram; 1] = [("init", "init", INIT_STACK_SIZE, &["end-reset"])];
/// The image of the probe of the power button (the ci job `power button`, init's table
/// `table-power-button`): the PL011's driver and the service `power`, on the kernel booted with
/// no firmware.
const POWER_BUTTON_PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-power-button"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("power", "power", 32 * 1024, &[]),
];
/// The profiles the programs of those boot images build with (spec 5.4,
/// 15.2): the image that ships with `--release`, the test images with
/// `checked`, the strict build of rt.
const BOOT_PROFILE: Profile = Profile::Release;
const TEST_PROFILE: Profile = Profile::Checked;
const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
/// The limit of a probe that runs on several CPUs: TCG makes each crossing
/// between vCPUs dear. posix-procs takes 40 s on a quiet Mac with four CPUs
/// and the runners of ci take twice that, with 1.6 in hand: 180 s; the
/// pthread probe takes 11 s an image, and gets three times its limit on one.
const PROCS_SMP_TIMEOUT: Duration = Duration::from_secs(180);
/// The limit of one CPU: a guard against a hang, not a measure. The probe takes 33 to 39 s on a quiet
/// host and 60 s and more under the load of a full `ci` (#920).
const PROCS_TIMEOUT: Duration = Duration::from_secs(180);

fn boot_timeout() -> Duration {
    if qemu::cpus() > 1 {
        BOOT_TIMEOUT * 3
    } else {
        BOOT_TIMEOUT
    }
}
/// The crowd of the steps probe under -icount, on the host's clock.
const STEPS_TIMEOUT: Duration = Duration::from_secs(600);
const TEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The probe of the departed process in the steps run, on the host's clock
/// (a few seconds when it passes).
const GONE_PROBE_TIMEOUT: Duration = Duration::from_secs(60);
/// The overflow probe's recursive function, as `llvm-nm -C` names it.
const OVERFLOW_PROBE_FN: &str = "karch::probe::recurse";
/// Tests only the `icount` build has, where virtual time counts
/// instructions and a stall of the host changes nothing: the check that the
/// run is under -icount; the measurements of portions, calls, round trips
/// and paths (spec 15.3); the tests that depend on how much of a quantum is
/// left or on where a timer fires, which only -icount makes repeatable;
/// and the teardown of a big process in hundreds of portions with
/// interrupts between them.
/// The test that ends the EL0 tests, and one of the tests of the calls: each
/// image of the kernel tests (`Variant::el0_half`) must have run.
const EL0_LAST_TEST: &str = "el0_tests_return_their_objects";
const CALLS_LAST_TEST: &str = "device_tree_matches_qemu_virt";
const ICOUNT_TESTS: [&str; 28] = [
    "drain_sections_weigh_their_threads",
    "virtual_time_counts_instructions",
    "memory_portions_are_measured",
    "wake_sections_are_measured",
    "teardown_portions_are_measured",
    "timer_firing_is_measured",
    "budget_firing_is_measured",
    "budget_chain_firing_is_measured",
    "budget_review_chain_firing_is_measured",
    "budget_reply_chain_firing_is_measured",
    "lift_walks_are_measured",
    "budget_notice_firing_is_measured",
    "reply_receive_is_measured",
    "lone_round_robin_thread_is_not_switched",
    "preempted_rr_thread_resumes_before_its_peer",
    "fast_path_arms_the_timer",
    "teardown_yields_to_a_pending_interrupt",
    "thread_exit_after_channel_close_is_measured",
    "thread_exit_notice_is_measured",
    "ipc_round_trip_is_measured",
    "long_call_yields_to_a_pending_interrupt",
    "interrupt_path_is_measured",
    "lpi_path_is_measured",
    "device_windows_are_measured",
    "upcall_calls_are_measured",
    "process_kill_with_a_level_is_measured",
    "suspension_paths_are_measured",
    "debug_calls_are_measured",
];
/// The rows of the line of `ipc_round_trip_is_measured`, in its order
/// (spec 15.3).
const ROUND_TRIP_ROWS: [&str; 6] = ["null", "switch", "fast", "slow", "buffer", "handles"];
/// The rows of the line of `memory_portions_are_measured`, in its order
/// (spec 15.3).
const MEMORY_PORTION_ROWS: [&str; 18] = [
    "create",
    "create_high",
    "map",
    "map_exec",
    "unmap",
    "protect",
    "protect_exec",
    "release",
    "first_map",
    "dma_create",
    "dma_release",
    "lazy_touch",
    "lazy_commit",
    "lazy_present",
    "lazy_release",
    "lazy_touch_full",
    "lazy_touch_worst",
    "lazy_commit_worst",
];
/// The rows of the line of `timer_firing_is_measured`, in its order (spec
/// 15.3).
const TIMER_PORTION_ROWS: [&str; 4] = ["interrupt", "fire", "set", "timers_8192"];
/// The rows of the line of `interrupt_path_is_measured`, in its order
/// (spec 15.3).
const INTERRUPT_PATH_ROWS: [&str; 4] = ["driver", "bind", "ack", "portion"];
/// The rows of the line of `device_windows_are_measured`, in its order
/// (spec 15.3).
const WINDOW_ROWS: [&str; 7] = [
    "create",
    "map",
    "release",
    "pin",
    "pages",
    "unpin_all",
    "msi_clean",
];
/// The rows of the line of `upcall_calls_are_measured`, in its order
/// (spec 15.3).
const UPCALL_ROWS: [&str; 5] = ["interrupt", "bind", "control", "request", "return"];
/// The rows of the line of `teardown_portions_are_measured`, in its order
/// (spec 15.3): the term B of the out-of-tree measurement is the longest of them.
const TEARDOWN_ROWS: [&str; 12] = [
    "buffers",
    "shell",
    "end_call",
    "threads_ready",
    "threads_budget",
    "threads_event",
    "teardown_threads",
    "child_threads",
    "session_buffers",
    "session_handles",
    "teardown_any",
    "threads",
];
/// Scoped direct-control, pick + park and continuation measurements.
const SUSPENSION_ROWS: [&str; 6] = [
    "control_stop_no_queue",
    "control_stop_cancel",
    "pick_park_selected",
    "control_continue",
    "resume_portion",
    "longest_portion",
];
/// The rows of the line of the test init's `normal_build_costs`, in its
/// order: the costs of the build that ships (spec 15.3).
const NORMAL_BUILD_ROWS: [&str; 5] = ["null", "clock", "yield", "notify", "round_trip"];
/// The line the shell of the normal build says once it connected to the
/// UART driver (spec 13.6): the driver registered, its output goes by
/// interrupts, and the shell's session works. The system lives on after
/// it, and xtask stops a boot on it.
const SHELL_CONNECTED: &str = "shell: connected to uart; type help for the commands";
/// Init's line once the first start of each record is done (spec 13.4).
const SERVICES_STARTED: &str = "init: services started";
/// The line of the UART driver at its start (spec 13.5).
const UART_LINE: &str = "uart: pl011 at 0x9000000, line 33";
/// The shell's prompt, with no newline after it.
const PROMPT: &str = "stafeto> ";
/// The lines of `crash uart` (spec 13.6): the shell's before its CRASH,
/// its line once it connected to the new instance of the driver, and its
/// line through debug_write once init marked the driver broken.
const CRASHING: &str = "shell: crashing uart";
const RECONNECTED: &str = "shell: uart restarted; connected again";
const BROKEN: &str = "shell: uart is broken; no console left";
/// The start of the kernel's line of a program fault (spec 7.9) for the
/// load from address 0 of the driver's CRASH, and of init's line of the
/// driver's end (spec 16.2).
const DRIVER_FAULT: &str = "process fault: data abort from EL0 (EC 0x24) ESR=0x";
const UART_ENDED: &str = "init: uart ended: ";
/// The lines of the shell's `help`, each whole (spec 13.6).
const HELP_LINES: [&str; 9] = [
    "help        list the commands",
    "echo WORDS  print the words",
    "uptime      the time since boot",
    "ps          the services and their state",
    "mem         the memory of each process",
    "bench       the round trip of a request and the latencies",
    "trace       show kernel events since the last trace",
    "crash uart  crash the UART driver; init restarts it",
    "logburst    write a burst of lines into the kernel log",
];
/// The bytes of the line the console dialog types while `bench` runs:
/// past the driver's ring of input (256 bytes), a READ (64) and the FIFO.
const TYPED_AHEAD: usize = 400;
/// How long a step of the console dialog waits for its answer; its first,
/// the driver's line, waits BOOT_TIMEOUT.
const DIALOG_STEP: Duration = Duration::from_secs(10);
/// The crowds of the terminal probe, 16 and 64 live members forked one by
/// one under -icount.
const CROWD_STEP: Duration = Duration::from_secs(20);
/// The names of the records of init's test table (services/init, feature
/// `table-test`), which the init that ships does not carry.
const TEST_TABLE_NAMES: [&str; 11] = [
    "sink", "echo", "slow", "device", "crash", "silent", "mute", "checker", "private", "hog",
    "oneshot",
];
/// Names of TEST_TABLE_NAMES that are words of init's own lines too: a
/// service that goes silent (`<name> went silent, killed from level ...`),
/// which the init that ships carries since its table has a service, and
/// `Ethernet address from the device tree`.
const INIT_WORDS: [&str; 2] = ["silent", "device"];
/// The start of the line init prints when the client `checker` of its
/// test table ends, and the whole line: its policy is never (spec 13.4).
/// xtask stops QEMU on it.
const CHECKER_END: &str = "init: checker ended: ";
const CHECKER_ENDED: &str = "init: checker ended: exit code 0, not restarted";
/// Init's decisions on five failures in a row of a service that always
/// restarts, in their order (spec 13.4, 16.2): four restarts, each pause
/// twice the one before, then the mark of a broken service. `crash` of
/// its test table fails so, and the UART driver under `crash uart`.
const CRASH_DECISIONS: [&str; 5] = [
    "restarts in 100 ms",
    "restarts in 200 ms",
    "restarts in 400 ms",
    "restarts in 800 ms",
    "broken: 5 failures in 60 s",
];
/// The lines init prints when its watchdog finds a service silent (spec
/// 13.4, 16.2), in their order: `mute`, which never registers, killed from
/// one above its ceiling of 30 four times and then broken, and `silent`,
/// killed from one above its ceiling of 32 and restarted.
const SILENT_KILLED: [&str; 6] = [
    "init: mute went silent, killed from level 31; restarts in 100 ms",
    "init: mute went silent, killed from level 31; restarts in 200 ms",
    "init: mute went silent, killed from level 31; restarts in 400 ms",
    "init: mute went silent, killed from level 31; restarts in 800 ms",
    "init: mute went silent, killed from level 31; broken: 5 failures in 60 s",
    "init: silent went silent, killed from level 33; restarts in 100 ms",
];
/// Where RAM starts on QEMU's `virt`.
const VIRT_RAM: u64 = 0x4000_0000;
/// The kernel's lines of the GIC on QEMU's GICv2 and GICv3 (spec 9).
const GIC_V2_LINE: &str = "gic        v2 distributor 0x8000000, cpu interface 0x8010000";
const GIC_V3_LINE: &str = "gic        v3 distributor 0x8000000, redistributor 0x80a0000";
/// The frequency of the counter of Apple's processors (CNTFRQ_EL0), which
/// HVF passes on.
const HVF_HZ: u64 = 24_000_000;
/// Lines of a run of the test init (tests/init) besides its TEST lines,
/// each whole: a formatted line longer than one debug_write, all 64 bytes
/// of x2-x9 in one debug_write, the bytes of a debug_write's length and no
/// more, and the kernel's line for the fault of a child with no code (spec
/// 7.9, 15.2), and the panics of the strict children on BAD_HANDLE, which
/// name the call (spec 5.4).
const TEST_INIT_LINES: [&str; 6] = [
    "init prints from EL0 in pieces of at most 64 bytes: this line takes 2 of them",
    "test init: debug_write prints all 64 bytes of x2 to x9 in order",
    "debug_write stops at its length",
    "process fault: instruction abort from EL0 (EC 0x20) ESR=0x82000007 FAR=0x1000 ELR=0x1000",
    "BAD_HANDLE from Notify",
    "BAD_HANDLE from HandleClose",
];
/// The children of the test init that fault with a line of the kernel on
/// the port (spec 7.9): the child with no code of
/// `child_fault_reason_reaches_the_parent` and the children with code of
/// the tests of faults, of `wfi` with the fault before it, of an orphan
/// that faults, the two loads through a device window on a hole (`ldr`, `ldar`) and the two of
/// `unaligned_load_in_a_device_window_faults`. The child
/// of `a_kernel_line_fills_records_in_turn` faults behind a window over
/// the console's page, and its line stays in the kernel log (spec 3.2).
const CHILD_FAULTS: usize = 16;
/// Children that fault with a line on several CPUs besides the unmap probe's (one for each CPU
/// past the first): the rounds of the probe of the ASIDs of ended processes
/// (tests/init/src/smp.rs).
const SMP_END_FAULTS: usize = 4;
/// The `process fault:` lines the test init makes on `cpus` CPUs. On several, the unmap probe
/// faults a reader on each CPU past the first.
fn test_init_faults(hvf: bool, cpus: usize) -> usize {
    let smp = if cpus > 1 {
        cpus - 1 + SMP_END_FAULTS
    } else {
        0
    };
    CHILD_FAULTS - 2 * usize::from(hvf) + smp
}
/// The panic of a child (tests/child, Role::Panic): rt prints where it
/// panicked, then this message on a line of its own (spec 13.2).
const CHILD_PANIC_AT: &str = "panic: panicked at tests/child/src/main.rs:";
const CHILD_PANIC: &str = "the child panics on purpose";
/// Where xtask's own programs (`raw_init`) start: lld's first address.
const RAW_INIT_ENTRY: u64 = 0x20_0000;
/// `ldr x0, [x0]`: init starts with x0 = 0, so this loads from page 0,
/// which nothing maps.
const LDR_X0_X0: u32 = 0xF940_0000;
/// `adr x1, .+0x1000`: x1 = the page after the code, raw_init's
/// read-only page.
const ADR_X1_NEXT_PAGE: u32 = 0x1000_8001;
/// `str x0, [x1]`.
const STR_X0_X1: u32 = 0xF900_0020;
/// `b .+0x1000`: a branch to the page after the code.
const B_NEXT_PAGE: u32 = 0x1400_0400;
/// init kills its own process: x0 = abi::INIT_PROCESS, then process_kill,
/// which does not return; if it did, the load through x0 would fault.
const KILL_ITSELF: [u32; 4] = [
    movz_x0(abi::INIT_PROCESS.0 as u16),
    movk_x0_lsl16((abi::INIT_PROCESS.0 >> 16) as u16),
    svc(abi::Call::ProcessKill.number()),
    LDR_X0_X0,
];
const _: () = assert!(
    abi::INIT_PROCESS.0 >> 32 == 0,
    "INIT_PROCESS takes two moves"
);
/// Tests the test init has (tests/init): its own count in `TESTS DONE`
/// could drop a test with the line.
const INIT_TESTS: u32 = 287;
/// The lines of the test init's
/// `window_over_the_console_sends_debug_write_to_the_log` (spec 3.2): the
/// first, written behind a window over the console's page, goes into the
/// kernel log alone and never reaches the port; the second, written once
/// the window went, comes whole.
const LOG_BEHIND: &str = "log marker: behind the window";
const LOG_IN_FRONT: &str = "log marker: in front of the window";
/// The line of 93 bytes the test init writes in tagged pieces with the port
/// the kernel's (tests/init/src/devices.rs, LONG).
const LOG_LONG: &str =
    "log marker: a line longer than one record, written in pieces while the kernel holds the port";
/// The rows of the test init's line `log ticks:` under -icount (spec
/// 15.3): a debug_write of 64 bytes into the kernel log and a read of a
/// full batch of it.
const LOG_ROWS: [&str; 2] = ["write", "take"];
/// The page of the PL011 of QEMU `virt`, the console's port.
const CONSOLE_PA: u64 = 0x0900_0000;
/// Tests the client `checker` of init's test table has (tests/svc).
const SVC_TESTS: u32 = 27;
/// What init prints for each table it refuses (services/init, features
/// `table-cycle` and `table-ceiling`), each line whole.
const REFUSED: [(&str, &[ImageProgram], &str); 2] = [
    (
        "boot-cycle.img",
        &CYCLE_PROGRAMS,
        "init: table refused: the connections make a cycle: a -> b -> a",
    ),
    (
        "boot-ceiling.img",
        &CEILING_PROGRAMS,
        "init: table refused: low at priority 40 is below the ceiling 50 of its client high",
    ),
];
/// A data segment bigger than the biggest memory object (abi::MAX_MEMORY)
/// by a page.
const HUGE_DATA: u64 = abi::MAX_MEMORY + bootimg::PAGE_SIZE;

/// A cargo profile of the programs of a boot image: `release`, or
/// `checked`, release with debug assertions (Cargo.toml), where BAD_HANDLE
/// from a typed call of rt or a drop panics (spec 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    Release,
    Checked,
    /// `release` with thin link-time optimization, 16 code generation units and line tables
    /// only (Cargo.toml): the build of a probe with a deliberate break, whose verdict is a
    /// line of the probe. A check of ticks, of the size of a program or of the image that
    /// ships never takes it.
    Light,
}

impl Profile {
    /// The arguments of `cargo build` that pick the profile.
    fn args(self) -> &'static [&'static str] {
        match self {
            Profile::Release => &["--release"],
            Profile::Checked => &["--profile", "checked"],
            Profile::Light => &["--profile", "light"],
        }
    }

    /// The directory of its builds under target_dir() and a triple.
    fn dir(self) -> &'static str {
        match self {
            Profile::Release => "release",
            Profile::Checked => "checked",
            Profile::Light => "light",
        }
    }
}

/// Kernel builds xtask makes; each keeps its own ELF and image under target_dir().
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Normal,
    Test,
    Baseline,
    Trace,
    TraceNormal,
    /// The kernel tests with the break of the debug session of this place in
    /// DEBUG_BREAKS (`cargo xtask debug-breaks`).
    TestDebug(u8),
    /// The kernel tests with those that need QEMU's `-icount` (qemu::ICOUNT).
    TestIcount,
    /// The second image of each kind of test build: the EL0 tests alone
    /// (`el0_half`), so that no test image comes near the limit.
    TestEl0,
    BaselineEl0,
    TraceEl0,
    TestIcountEl0,
    /// The build with the time stamps of the kernel (feature `stamps`):
    /// `cargo xtask net-trace` and the measures with it use it; no other
    /// run and no ci image does.
    Stamps,
    StampsDetail,
    /// The kernel tests of the icount build with the time stamps in, and
    /// the second image of them (`kernel-test 512M icount-stamps`).
    TestIcountStamps,
    TestIcountStampsEl0,
    TestDetail,
    TestDetailEl0,
    /// The "profile" kernel (feature `stamps-pc`): the sampler of the program counter
    /// (`cargo xtask pc-profile`, `cargo xtask profile`); no ci image of the system has it.
    StampsPc,
    /// The profile kernel with a wrong address in the sample, a fixed period and a catch-up
    /// after a miss: the probe `pc-profile` must fail on each (`cargo xtask pc-breaks`).
    StampsPcAddress,
    StampsPcNoJitter,
    StampsPcCatchUp,
    /// The normal kernel with code a build without `stamps-pc` must not have
    /// (`break-pc-text`): `cargo xtask pc-identity` must see its `.text` differ.
    TextBreak,
    /// The kernel tests of the icount build with the sampler in (`kernel-test 512M
    /// icount-stamps-pc`), and the second image of them.
    TestIcountStampsPc,
    TestIcountStampsPcEl0,
    /// The kernel tests with the sampler in, off icount (`kernel-test 512M stamps-pc`): the calls
    /// and the bounds of the ring run alongside the stamped OBJ check in ci.
    TestStampsPc,
    TestStampsPcEl0,
    FaultProbe,
    OverflowProbe,
    /// PSCI refuses CPU_ON for the third CPU (`smp_cpu_on`).
    CpuOnRefused,
    /// CPU 1 fails a check right after it is up (`smp_cpu_check`).
    CpuCheckProbe,
    /// The reader of the queue of commands steps over a position not yet
    /// filled (`cmd_queue_break`).
    TestCmdSkip,
    TestReclaimSpaces,
    TestFpSwitchSkipped,
    /// The kernel tests with the redistributor window of 8 CPUs
    /// (`break-redist-window`).
    TestRedistWindow,
    /// The kernel tests with a walk over a set of CPUs that drops the highest
    /// one (`break-cpu-top-bit`).
    TestCpuTopBit,
    TestWaitTopBitEl0,
    /// CPU 1 overflows its stack; the kernel finds no memory for the stack of
    /// CPU 3; the guard page of the other CPUs' stacks is mapped
    /// (`smp_stacks`).
    CpuOverflowProbe,
    CpuGuardProbe,
    CpuGuardName,
    CpuStackRefused,
    TestCpuGuard,
    /// Every CPU writes lines at once, with and without a window over the console's
    /// port (`smp_console`), and the same with no lock on the port.
    ConsoleProbe,
    ConsoleNoPortLock,
    /// A window between the post of a command and its flush, and the end of
    /// a thread inside it (`smp_window`).
    WindowProbe,
    /// The same without the look under OBJ at a request for the entry before
    /// a receive or a send waits (`smp_window`), and with a receive that gives
    /// OBJ back between its look at the head of a queue and the take of the
    /// request.
    WindowNoBlockCheck,
    WindowBreakOneSection,
    /// The same without the second look at the life of the process after the
    /// portion of a mem_map RX gave OBJ back (`smp_window`).
    WindowNoAliveCheck,
    /// The same without the second look at x3 and x5 of process_create after
    /// the gap between its sections (`smp_window`).
    WindowNoSpawnCheck,
    /// ASIDs 4 bits wide, so that a generation begins every dozen switches of
    /// address space (`smp_asid`), and the same with one deliberate break
    /// each: no reserved ASIDs, no deferred flush, no `aside1is` at the end
    /// of a process, an ASID that goes before the other CPUs left the
    /// tables, and an unmap whose TLBI stays on its CPU.
    AsidProbe,
    AsidNoReserved,
    AsidNoFlush,
    AsidNoAside,
    AsidEarly,
    UnmapLocal,
    /// ASIDs 3 bits wide, for the boot of the shell under VZ (`vz::smp_asid`).
    AsidProbe3,
    /// The counters of kernel time and OBJ waits of each CPU (`smp_measure`).
    SmpMeasure,
    /// The checks of OBJ (kernel feature `obj-checks`) in the kernel of the
    /// test init on four CPUs (`smp_probes`).
    SmpChecks,
    /// A wait inside the removal of any thread from a ready queue
    /// (kernel feature `ready-gap`; `posix-procs` with STAFETO_READY_GAP).
    ReadyGap,
    /// The CPUs poll in the idle loop on every machine, and on none, for the
    /// limits under `-icount` and the pairs of images on Apple silicon
    /// (kernel features `idle-poll`, `no-idle-poll`).
    IdlePoll,
    NoIdlePoll,
    /// The counters with the poll off, the partner of `SmpMeasure` on
    /// Apple silicon.
    SmpMeasureNoPoll,
    /// The poll with a window of 1 ms, and with one deliberate break each:
    /// the bell written apart from the look at POLLING, no drain after a
    /// bell, no look at ISR_EL1 in the window (`smp_idle_bell`).
    IdleProbe,
    IdleNoBell,
    IdleNoDrain,
    IdleNoIrq,
    /// The stage marks of the first boot on EC2 (kernel feature `early-marks`,
    /// `xtask aws`).
    EarlyMarks,
    /// The same on a board whose console is a PL011 the loader tells nothing of
    /// (kernel feature `early-marks-pl011`, `cargo xtask pi5 --marks`).
    Pi5Marks,
    /// The kernel of the Raspberry Pi 5 (kernel feature `stop-reset`, `cargo xtask pi5`).
    Pi5,
    /// The ITS with the ladder of page sizes from 64 KiB and the tables
    /// treated as non-shareable (kernel features `its-page-64k`,
    /// `its-nonshare`; `cargo xtask efi EFI its-64k`).
    ItsProbe,
    /// `ItsProbe` that also keeps the headers of line pieces (the features of both): the probe
    /// images with no console service under `STAFETO_ITS_PROBE` (`probe_kernel`).
    ItsProbeKeepPieces,
    /// The kernel tests under `-icount` with an ITS that seems slow (kernel
    /// feature `its-slow`): the bounds must hold when the commands of
    /// teardown run late (`cargo xtask its-slow`), and with the break that
    /// waits for them in one portion (`break-its-loop`) the bound that
    /// guards B_4 must fail.
    TestIcountItsSlow,
    TestIcountItsLoop,
    /// The kernel tests with an ITS that seems slow and a wait that does not
    /// end at a pending interrupt (`break-its-wait-no-poll`): the test
    /// `its_wait_ends_at_a_pending_interrupt` must fail.
    TestItsWaitNoPoll,
    /// The kernel tests with a check of the mapping that reads GITS_CREADR on
    /// every call (`break-its-mapped-reads`), and with one that takes the
    /// commands sent for commands run (`break-its-mapped-trusts-sent`)
    /// (`cargo xtask its-mapped`).
    TestItsMappedReads,
    TestItsMappedTrustsSent,
    /// The kernel tests, and the boot, with the limit on the rate of LPIs
    /// broken (`cargo xtask lpi-gate`).
    TestLpiGateOpen,
    TestLpiGateOpenEl0,
    TestLpiGateBoundOnly,
    TestLpiGateBoundOnlyEl0,
    TestLpiGateHandOffEl0,
    LpiGatePriority,
    /// The boot whose check of the closed gate leaves the mask open (`break-lpi-gate-mask`).
    LpiGateMask,
    /// The kernel tests with the breaks of the write-combined window
    /// (`break-window-wc-ignored`, `break-window-wc-console`) and of the pin
    /// of memory to a device (kernel decision llq, 2026-12-18): each fails
    /// its own test (`cargo xtask llq-kernel`).
    TestWindowWcIgnored,
    TestWindowWcConsole,
    TestDmaPinNoRef,
    TestDmaPinWindow,
    TestDmaPinTwice,
    /// The kernel tests and probe kernels with the planted breaks of the
    /// watchdog over init, and the probe kernel of a report that sticks
    /// (`cargo xtask watchdog`).
    WdogNoCheckTest,
    WdogFeedIgnoredTest,
    WdogNoSuspectTest,
    WdogNoLastTest,
    WdogFeedRevivesTest,
    WdogNoRightTest,
    WdogSaysArmedTest,
    WdogOneCpuTest,
    WdogDecideOnlyTest,
    WdogPanicOffBreak,
    WdogPanicResetBreak,
    WdogOffIgnoredBreak,
    WdogStuckReport,
    WdogStuckNoLastBreak,
    WdogNoDecideBreak,
    WdogSecondPanic,
    WdogSecondResetsBreak,
    WdogExceptionReport,
    WdogPanickingFirstBreak,
    /// The kernel tests with the breaks of the late refund (spec 7.5): none
    /// (`break-refund-after-quota`) or a second one (`break-refund-twice`);
    /// each fails its test (`cargo xtask quota-refund`).
    TestRefundAfterQuota,
    TestRefundTwice,
    /// The kernel tests with a suspension that forgets the reference of a
    /// continuation whose portion runs (`cargo xtask suspend-continuation`).
    TestSuspendContinuation,
    /// The kernel tests with the shell of an ended process queued at the level
    /// of its last reference alone (`cargo xtask shell-level`).
    TestShellLevel,
    /// The kernel tests with a CPU that keeps the SCTLR_EL1 of head.S (`cargo xtask
    /// sctlr-cpus`).
    TestSecondarySctlr,
    /// The kernel tests with the breaks of the lazy memory object (kernel
    /// decision lazy, 2026-12-21): the handle with the rights of an eager
    /// object (`break-lazy-rights`), a mapping into another process
    /// (`break-lazy-foreign-map`), a touch in a mapping with no access
    /// (`break-lazy-no-access`); each fails its own test (`cargo xtask
    /// lazy-kernel`).
    TestLazyRights,
    TestLazyForeignMap,
    TestLazyNoAccess,
    /// An abandoned mem_protect leaves the new access in the entry of a lazy mapping
    /// (`break-protect-abandon-new`, `cargo xtask lazy-kernel`).
    TestProtectAbandonNew,
    /// The EL0 half of the kernel tests with the breaks of the two-CPU tests of lazy touches
    /// (`break-lazy-no-zero`, `break-lazy-charge-twice`, `break-lazy-offset`,
    /// `break-lazy-stale-access`); each fails its own test on two CPUs (`cargo xtask
    /// lazy-kernel`).
    TestLazyNoZero,
    TestLazyChargeTwice,
    TestLazyOffset,
    TestLazyStaleAccess,
    /// As above, for the breaks of the refusals of a touch (`break-lazy-no-busy`,
    /// `break-lazy-no-alive`).
    TestLazyNoBusy,
    TestLazyNoAlive,
    /// The touch of a process that ended goes to the fault of the program
    /// (`break-lazy-ended-fault`), which the race with the exit sees.
    TestLazyEndedFault,
    /// The breaks of the races of one page on two CPUs (`break-lazy-pair-taken`,
    /// `break-lazy-unmap-keeps`, `break-lazy-fail-refund`), each failing its own test of
    /// `ktest::el0::lazy_pair` (`cargo xtask lazy-kernel`).
    TestLazyPairTaken,
    TestLazyUnmapKeeps,
    TestLazyFailRefund,
    /// The kernel tests with the breaks of the hold of OBJ in mem_map (#753): the look at the
    /// buffers of many threads back in the first section (`break-map-one-section`) and no look
    /// in the section after the entry (`break-map-late-buffers`), which a test catches, and 16
    /// pages of a lazy object a portion (`break-map-lazy-portion`), which the longest hold of
    /// the icount run catches (`cargo xtask map-hold`).
    TestMapOneSection,
    TestIcountMapLazyPortion,
    TestIcountMapLazyPortionEl0,
    TestMapLateBuffers,
    /// The normal kernel with the check of the mapping that reads GITS_CREADR on every call
    /// (`break-its-mapped-reads`): the image `aws image --ack-reads` is the A side of the A/B
    /// of kernel decision irq-ack, 2026-12-18.
    AckReads,
    LpiBatchOne,
    LpiBatchOneWide,
    TestIcountItsSlowEl0,
    TestIcountItsLoopEl0,
    /// The self-test of the ITS (kernel feature `its-int`, `cargo xtask
    /// its-int`; `cargo xtask aws image --its-int` for EC2), and the same
    /// with every event mapped to CPU 0's collection.
    ItsInt,
    ItsIntBreak,
    /// The boot self-test of the ITS with events that cannot arrive (kernel
    /// feature `its-int-drop`, `cargo xtask its-drop`): MSI must go off with
    /// a line; with `break-its-selftest-ignore` it stays on.
    ItsDrop,
    ItsDropIgnore,
    /// Each CPU takes the LPI of the self-test 200 ms late (kernel feature
    /// `its-int-late`, `cargo xtask its-drop`): MSI must stay on.
    ItsLate,
    /// Every redistributor comes with EnableLPIs and tables of its own (kernel
    /// feature `its-lpis-preset`, `cargo xtask its-lpis`), and the break that
    /// does not clear the bit.
    ItsPreset,
    ItsPresetBreak,
    /// The self-test image of EC2 with the queue and the property table back on
    /// 4 KiB and 8 KiB blocks (`cargo xtask aws image --its-align-4k`).
    ItsIntAlign4k,
    /// The kernel tests of the first image with the boot seed left in the
    /// device tree (kernel feature `break-seed-wipe`, `cargo xtask
    /// seed-breaks`): the test of the wipe must fail, and only it.
    SeedNoWipe,
    /// The same with the identity seed left in the device tree (kernel feature
    /// `break-identity-wipe`): the test `identity_seed_is_taken_and_cleared_in_the_tree` fails.
    IdentityNoWipe,
    /// The kernel that copies the device tree for init before the seeds leave it (kernel
    /// feature `break-tree-copy-early`, `cargo xtask seed-breaks`): the test init's test of the
    /// copy must fail, and only it.
    TreeCopyEarly,
    /// The normal kernel whose boot log drops its fourth write (kernel feature
    /// `break-boot-log`, `cargo xtask net-cwrelay`): the stream of the console feed lacks a
    /// line of the kernel, and the check of the boot lines must refuse it.
    BootLogBreak,
    /// The normal kernel whose port shows the headers of the pieces of long
    /// lines (kernel feature `keep-pieces`). The probe images that have no
    /// console service run on it, so that `Untag` assembles the lines whole
    /// and no record of another writer cuts one; `cargo xtask
    /// console-strip-break`: the init tests on it must fail the check that
    /// the normal kernel strips the headers.
    KeepPieces,
    /// The normal kernel with one deliberate break of the time budgets each
    /// (kernel features `break-budget-*`, `cargo xtask budget-breaks`): a bind
    /// that binds nothing, a boost of a notification slot that survives the
    /// exhaustion, a thread that keeps its level when its budget is gone and
    /// a replenishment that never applies, which the probe
    /// `budget-hog` must catch, and with the kernel tests a thread with no
    /// budget that ignores the level of its process, which they must catch.
    BudgetOff,
    BudgetSlotKeeps,
    BudgetRefill,
    BudgetKeepLevel,
    BudgetNoFree,
    BudgetChildFree,
    /// A server whose work for a client is never lent to the client
    /// (`break-budget-forgive-loan`): the loan phase of the probe
    /// `budget-hog` must catch it.
    BudgetForgiveLoan,
    /// A debt above two budgets moves the head in ticks alone
    /// (`break-budget-forgive-debt`): the debt phase of the probe
    /// `budget-hog` must catch it.
    BudgetForgiveDebt,
    /// A request that queues behind a server whose budget is gone does not
    /// lift it (`break-budget-no-queue-lift`): the queue phase of the probe
    /// `budget-hog` must catch it, and, with the kernel tests
    /// (`BudgetNoQueueLiftTest`), the tests of the lift.
    BudgetNoQueueLift,
    BudgetNoQueueLiftTest,
    /// `reply_receive` that returns to EL0 between its reply and its receive
    /// (`break-reply-receive-split`): the kernel test
    /// `reply_receive_takes_the_queued_request_at_its_level` must catch it. The
    /// loan phase of the probe `budget-hog` shows the break only with some
    /// code of `Token::reply_receive` in the user library, so the probe does not judge it.
    ReplyReceiveSplitTest,
    /// An overrun that posts nothing to the budget's place
    /// (`break-budget-overrun-silent`): the overrun phase of the probe
    /// `budget-hog` must catch it, and, with the kernel tests
    /// (`BudgetOverrunSilentTest`), the test of the place.
    BudgetOverrunSilent,
    BudgetOverrunSilentTest,
    /// A budget that runs out as its thread stops running sets no event
    /// (`break-budget-blocked-no-event`): the kernel test of a client whose
    /// budget runs out in its `send` must catch it.
    BudgetBlockedNoEventTest,
    /// A sender that rises in a channel's queue lifts no holder
    /// (`break-requeue-no-holder-lift`): the kernel test of a replenished
    /// client in the queue must catch it.
    RequeueNoHolderLiftTest,
    /// A queued sender that leaves its level only with a holder that has no
    /// budget left (`break-queue-expect-demoted-only`): the kernel test of a
    /// holder that runs out behind a queued sender must catch it.
    QueueExpectDemotedOnlyTest,
    /// A debtor that passes its debt on with no payer (`break-owe-no-payer`):
    /// the kernel test of the debt of such a holder must catch it.
    OweNoPayerTest,
    /// A reply between the halves that takes the level of a thread waiting in
    /// receive (`break-relift-receiver`): the kernel test of a service of two
    /// threads must catch it.
    ReliftReceiverTest,
    /// An unboost that leaves the client's level (`break-unboost-keeps-client`):
    /// the kernel test of a receive after the sender went must catch it.
    UnboostKeepsClientTest,
    /// The kernel tests with `break-replenish-keeps-level`: `a_replenishment_drops_the_level_of_a_sender_that_is_gone` must
    /// catch it.
    ReplenishKeepsLevelTest,
    /// The kernel tests with `break-review-keeps-loan`: `a_dropped_level_takes_the_time_lent_for_it` must
    /// catch it.
    ReviewKeepsLoanTest,
    /// The kernel tests with `break-payer-not-passed`: `the_next_queued_sender_takes_the_payment_over` must
    /// catch it.
    PayerNotPassedTest,
    /// The kernel tests with `break-request-holder-no-payer`: `a_queued_sender_pays_for_a_request_whose_client_ended` must
    /// catch it.
    RequestHolderNoPayerTest,
    /// The kernel tests with `break-payer-over-serving`: `a_queued_sender_leaves_the_server_of_the_holder_named` must
    /// catch it.
    PayerOverServingTest,
    /// The kernel tests with `break-relift-under-notice`: `a_request_under_a_notification_leaves_its_level_to_the_holder` must
    /// catch it.
    ReliftUnderNoticeTest,
    /// The kernel tests with `break-asker-no-payer`: `a_request_under_a_notification_leaves_its_level_to_the_holder` must
    /// catch it.
    AskerNoPayerTest,
    /// The kernel tests with `break-asker-not-next`: `a_request_left_behind_a_served_one_gives_its_level` must
    /// catch it.
    AskerNotNextTest,
    /// The kernel tests with `break-pass-payer-no-asker`: `a_payer_that_leaves_under_a_notification_passes_to_the_recorded_sender` must
    /// catch it.
    PassPayerNoAskerTest,
    /// A lift that goes on past a thread it did not raise
    /// (`break-lift-no-rise`): the kernel test of the cycle between two CPUs
    /// must catch it.
    LiftNoRiseTest,
    /// The replenishment of a budget that weighs what a timer does in a
    /// portion of firings (`break-fire-lift-weight`): the kernel test of the
    /// thread at 63 must catch it.
    FireLiftWeightTest,
    /// A stint that begins at the decision and runs through the entries for
    /// interrupts (`break-stint-visit`): the test init's overrun test must
    /// catch it (`budget-breaks`).
    StintVisitBreak,
    /// An unbind that leaves the thread at the level its budget gave it
    /// (`break-budget-unbind-keeps`): the kernel tests of the unbind must
    /// catch it.
    BudgetUnbindKeepsTest,
    /// A thread that took a notification and received again goes on holding
    /// it for the lift of the queue (`break-notice-holder-keeps`): the kernel
    /// tests of the lift must catch it.
    NoticeHolderKeepsTest,
    /// A `reply_receive` that leaves the copy of its reply waiting while its
    /// receive delivers a request (`break-reply-receive-copy`): the kernel
    /// tests of the call must catch it.
    ReplyReceiveCopyTest,
    /// Breaks the kernel tests of the rebind and the payer pin: a holder's lift
    /// that names no payer (`break-notice-payer-none`), an unbind that does not
    /// charge the stint that runs (`break-budget-unbind-no-charge`), and one
    /// that leaves the event of the budget in the heap
    /// (`break-budget-unbind-keeps-event`).
    NoticePayerNoneTest,
    BudgetUnbindNoChargeTest,
    BudgetUnbindKeepsEventTest,
    /// A thread that ends without its budget charged for the stint that runs
    /// (`break-budget-exit-no-charge`): the kernel tests of the end must catch
    /// it.
    BudgetExitNoChargeTest,
    /// An end of a thread that counts its untold overrun as told
    /// (`break-budget-exit-forgets`): the kernel test of the end must catch it.
    BudgetExitForgetsTest,
    /// A replenishment event that stays in the heap of the level its thread's
    /// base had when it was armed (`break-budget-event-keeps-level`): the
    /// kernel test of the event must catch it.
    BudgetEventKeepsLevelTest,
    /// The same break in the image of the EL0 tests, where the test of a
    /// thread that raises its base and a thread above it that spins runs.
    BudgetEventKeepsLevelEl0,
    /// A holder that is not lifted again by the request that waits after a
    /// receive that took a notification (`break-relift-notice`), or after the
    /// reply between the halves of `reply_receive` (`break-relift-reply`).
    LiftAgainNoticeTest,
    LiftAgainReplyTest,
    /// The same two breaks in the kernel the probes of the budgets boot (`cargo xtask
    /// budget-breaks`): the kernel tests of `budget-hog` judge both, and the one-CPU level-40
    /// numbers of `service-budget breaks` are printed for information.
    LiftAgainNotice,
    LiftAgainReply,
    LogSeenBreak,
    /// The irq_ack of the log's binding that does not look at the rings
    /// (`break-log-wake`): the kernel test of the arming must catch it
    /// (`cargo xtask log-wake-break`, and `budget-breaks`).
    LogWakeBreakTest,
    /// The post made in the call that claimed the arming (`break-log-post-in-call`): the
    /// kernel test of the takes of `OBJ` must catch it.
    LogPostInCallBreakTest,
    /// The turn of the SGI of the log's wake that posts nothing (`break-log-post`): the check
    /// of the console's driver must fail the run (`log-wake-break`).
    LogPostBreak,
    /// `LogWakeBreakTest` with the tests at EL0, where the writer on another CPU races the
    /// arming.
    LogWakeBreakEl0,
    /// A request that tells the receiver's own base as its level
    /// (`break-lent-level`), and a wait channel that lends a level
    /// (`break-lent-notice`): the kernel tests of the level must catch each
    /// (`cargo xtask lent-breaks`, and `budget-breaks`).
    LentLevelTest,
    LentNoticeTest,
    /// The last copy of a session that wakes a receiver with a budget in the
    /// section that lets it go (`break-gone-at-once`): the kernel test of the
    /// CLIENT_GONE that waits fails (`cargo xtask lent-breaks`, and
    /// `budget-breaks`).
    GoneAtOnceTest,
    /// The kernel tests under -icount whose stage Close does not weigh a
    /// sender's handles (`break-close-transit-weight`): the test of the
    /// portions must fail (`cargo xtask lent-breaks`).
    CloseTransitWeightTest,
    /// A stage Threads of a teardown that weighs a budget as nothing
    /// (`break-threads-budget-weight`): the row `threads_budget` must catch it.
    ThreadsBudgetWeightTest,
    /// One that weighs an event of a budget in a heap as nothing
    /// (`break-threads-event-weight`): the row `threads_event` must catch it.
    ThreadsEventWeightTest,
    /// Wakes that put an event into a heap weighed as plain ones
    /// (`break-wake-weight`): the columns `debt` and `single` must catch it.
    WakeWeightTest,
    /// A new level or a boost of a drain weighed as a plain command
    /// (`break-drain-lift-weight`), and a drain that rings itself for timers
    /// alone (`break-drain-ring`): the test of the drain sections catches
    /// them.
    DrainLiftWeightTest,
    DrainRingTest,
    /// A wake that takes the due entry of a budget out of the heap
    /// (`break-budget-wake-removes`): the columns `armed` must catch it.
    WakeRemovesTest,
    /// A continuation queued without the top level of its parked threads
    /// (`break-parked-top`): the test of its level must catch it.
    ParkedTopTest,
    /// A level asked by another CPU that stands over the thread's own newer
    /// one (`break-level-ask-stands`): the test of the two must catch it.
    LevelAskStandsTest,
    /// A command BOOST posted again for a level already asked (`break-boost-repeat`): the test
    /// of the record must catch it.
    BoostRepeatTest,
    /// The ordinary commands of other CPUs served whatever runs
    /// (`break-cmd-no-defer`), a CPU that stays marked as deferring them
    /// (`break-cmd-stays-parked`) and deferred commands with no deadline
    /// (`break-cmd-no-due`): the test of the two queues must catch each.
    CmdNoDeferTest,
    CmdStaysParkedTest,
    CmdNoDueTest,
    /// A review of the level keeps the record of the boost asked
    /// (`break-boost-keep-review`): the test of the record must catch it.
    BoostKeepReviewTest,
    /// Every request for an entry interrupts the CPU of its target
    /// (`break-ring-every-request`).
    RingEveryRequestTest,
    /// A raise of a queued object to its own level interrupts the CPU of its
    /// queue (`break-ring-equal-level`).
    RingEqualLevelTest,
    /// A raise of a queued object to its own level takes the only item of
    /// that level out and puts it back (`break-raise-bares-level`).
    RaiseBaresLevelTest,
    /// The probe kernel that enters again at the return of an entry (`break-entry-no-skip`).
    EntryNoSkip,
    /// The probe kernel that skips that entry and arms no deadline (`break-entry-no-deadline`).
    EntryNoDeadline,
    /// The kernel whose window of the interrupted code is 0 long (`break-entry-no-window`).
    EntryNoWindow,
}

impl Variant {
    const ALL: [Variant; 248] = [
        Variant::Normal,
        Variant::TraceNormal,
        Variant::Test,
        Variant::TestEl0,
        Variant::TestIcount,
        Variant::TestIcountEl0,
        Variant::Stamps,
        Variant::StampsDetail,
        Variant::TestIcountStamps,
        Variant::TestIcountStampsEl0,
        Variant::TestDetail,
        Variant::TestDetailEl0,
        Variant::StampsPc,
        Variant::StampsPcAddress,
        Variant::StampsPcNoJitter,
        Variant::StampsPcCatchUp,
        Variant::TextBreak,
        Variant::TestIcountStampsPc,
        Variant::TestIcountStampsPcEl0,
        Variant::TestStampsPc,
        Variant::TestStampsPcEl0,
        Variant::FaultProbe,
        Variant::OverflowProbe,
        Variant::CpuOnRefused,
        Variant::CpuCheckProbe,
        Variant::TestCmdSkip,
        Variant::TestReclaimSpaces,
        Variant::TestFpSwitchSkipped,
        Variant::TestRedistWindow,
        Variant::TestCpuTopBit,
        Variant::TestWaitTopBitEl0,
        Variant::CpuOverflowProbe,
        Variant::CpuGuardProbe,
        Variant::CpuGuardName,
        Variant::CpuStackRefused,
        Variant::TestCpuGuard,
        Variant::ConsoleProbe,
        Variant::ConsoleNoPortLock,
        Variant::WindowProbe,
        Variant::WindowNoBlockCheck,
        Variant::WindowBreakOneSection,
        Variant::WindowNoAliveCheck,
        Variant::WindowNoSpawnCheck,
        Variant::AsidProbe,
        Variant::AsidNoReserved,
        Variant::AsidNoFlush,
        Variant::AsidNoAside,
        Variant::AsidEarly,
        Variant::UnmapLocal,
        Variant::AsidProbe3,
        Variant::SmpMeasure,
        Variant::SmpChecks,
        Variant::ReadyGap,
        Variant::IdlePoll,
        Variant::NoIdlePoll,
        Variant::SmpMeasureNoPoll,
        Variant::IdleProbe,
        Variant::IdleNoBell,
        Variant::IdleNoDrain,
        Variant::IdleNoIrq,
        Variant::EarlyMarks,
        Variant::Pi5Marks,
        Variant::Pi5,
        Variant::ItsProbe,
        Variant::ItsProbeKeepPieces,
        Variant::TestIcountItsSlow,
        Variant::TestIcountItsLoop,
        Variant::TestItsWaitNoPoll,
        Variant::TestItsMappedReads,
        Variant::TestItsMappedTrustsSent,
        Variant::TestLpiGateOpen,
        Variant::TestLpiGateOpenEl0,
        Variant::TestLpiGateBoundOnly,
        Variant::TestLpiGateBoundOnlyEl0,
        Variant::TestLpiGateHandOffEl0,
        Variant::LpiGatePriority,
        Variant::LpiGateMask,
        Variant::TestWindowWcIgnored,
        Variant::TestWindowWcConsole,
        Variant::TestDmaPinNoRef,
        Variant::TestDmaPinWindow,
        Variant::TestDmaPinTwice,
        Variant::WdogNoCheckTest,
        Variant::WdogFeedIgnoredTest,
        Variant::WdogNoSuspectTest,
        Variant::WdogNoLastTest,
        Variant::WdogFeedRevivesTest,
        Variant::WdogNoRightTest,
        Variant::WdogSaysArmedTest,
        Variant::WdogOneCpuTest,
        Variant::WdogDecideOnlyTest,
        Variant::WdogPanicOffBreak,
        Variant::WdogPanicResetBreak,
        Variant::WdogOffIgnoredBreak,
        Variant::WdogStuckReport,
        Variant::WdogStuckNoLastBreak,
        Variant::WdogNoDecideBreak,
        Variant::WdogSecondPanic,
        Variant::WdogSecondResetsBreak,
        Variant::WdogExceptionReport,
        Variant::WdogPanickingFirstBreak,
        Variant::TestRefundAfterQuota,
        Variant::TestRefundTwice,
        Variant::TestSuspendContinuation,
        Variant::TestShellLevel,
        Variant::TestSecondarySctlr,
        Variant::TestLazyRights,
        Variant::TestLazyForeignMap,
        Variant::TestLazyNoAccess,
        Variant::TestProtectAbandonNew,
        Variant::TestLazyNoZero,
        Variant::TestLazyChargeTwice,
        Variant::TestLazyOffset,
        Variant::TestLazyStaleAccess,
        Variant::TestLazyNoBusy,
        Variant::TestLazyNoAlive,
        Variant::TestLazyEndedFault,
        Variant::TestLazyPairTaken,
        Variant::TestLazyUnmapKeeps,
        Variant::TestLazyFailRefund,
        Variant::TestDebug(0),
        Variant::TestDebug(1),
        Variant::TestDebug(2),
        Variant::TestDebug(3),
        Variant::TestDebug(4),
        Variant::TestDebug(5),
        Variant::TestDebug(6),
        Variant::TestDebug(7),
        Variant::TestDebug(8),
        Variant::TestDebug(9),
        Variant::TestDebug(10),
        Variant::TestDebug(11),
        Variant::TestDebug(12),
        Variant::TestDebug(13),
        Variant::TestDebug(14),
        Variant::TestDebug(15),
        Variant::TestDebug(16),
        Variant::TestDebug(17),
        Variant::TestDebug(18),
        Variant::TestDebug(19),
        Variant::TestDebug(20),
        Variant::TestDebug(21),
        Variant::TestDebug(22),
        Variant::TestDebug(23),
        Variant::TestDebug(24),
        Variant::TestDebug(25),
        Variant::TestDebug(26),
        Variant::TestDebug(27),
        Variant::TestDebug(28),
        Variant::TestDebug(29),
        Variant::TestDebug(30),
        Variant::TestDebug(31),
        Variant::TestDebug(32),
        Variant::TestMapOneSection,
        Variant::TestIcountMapLazyPortion,
        Variant::TestIcountMapLazyPortionEl0,
        Variant::TestMapLateBuffers,
        Variant::AckReads,
        Variant::LpiBatchOne,
        Variant::LpiBatchOneWide,
        Variant::TestIcountItsSlowEl0,
        Variant::TestIcountItsLoopEl0,
        Variant::ItsInt,
        Variant::ItsIntBreak,
        Variant::ItsDrop,
        Variant::ItsDropIgnore,
        Variant::ItsLate,
        Variant::ItsPreset,
        Variant::ItsPresetBreak,
        Variant::ItsIntAlign4k,
        Variant::SeedNoWipe,
        Variant::IdentityNoWipe,
        Variant::TreeCopyEarly,
        Variant::BootLogBreak,
        Variant::KeepPieces,
        Variant::BudgetOff,
        Variant::BudgetSlotKeeps,
        Variant::BudgetRefill,
        Variant::BudgetKeepLevel,
        Variant::BudgetNoFree,
        Variant::BudgetChildFree,
        Variant::BudgetForgiveLoan,
        Variant::BudgetForgiveDebt,
        Variant::BudgetNoQueueLift,
        Variant::BudgetNoQueueLiftTest,
        Variant::ReplyReceiveSplitTest,
        Variant::BudgetOverrunSilent,
        Variant::BudgetOverrunSilentTest,
        Variant::BudgetBlockedNoEventTest,
        Variant::RequeueNoHolderLiftTest,
        Variant::QueueExpectDemotedOnlyTest,
        Variant::OweNoPayerTest,
        Variant::ReliftReceiverTest,
        Variant::UnboostKeepsClientTest,
        Variant::ReplenishKeepsLevelTest,
        Variant::ReviewKeepsLoanTest,
        Variant::PayerNotPassedTest,
        Variant::RequestHolderNoPayerTest,
        Variant::PayerOverServingTest,
        Variant::ReliftUnderNoticeTest,
        Variant::AskerNoPayerTest,
        Variant::AskerNotNextTest,
        Variant::PassPayerNoAskerTest,
        Variant::LiftNoRiseTest,
        Variant::FireLiftWeightTest,
        Variant::StintVisitBreak,
        Variant::BudgetUnbindKeepsTest,
        Variant::NoticeHolderKeepsTest,
        Variant::ReplyReceiveCopyTest,
        Variant::NoticePayerNoneTest,
        Variant::BudgetUnbindNoChargeTest,
        Variant::BudgetUnbindKeepsEventTest,
        Variant::BudgetExitNoChargeTest,
        Variant::BudgetExitForgetsTest,
        Variant::BudgetEventKeepsLevelTest,
        Variant::BudgetEventKeepsLevelEl0,
        Variant::LiftAgainNoticeTest,
        Variant::LiftAgainNotice,
        Variant::LiftAgainReply,
        Variant::LogSeenBreak,
        Variant::LogWakeBreakTest,
        Variant::LogPostInCallBreakTest,
        Variant::LogPostBreak,
        Variant::LogWakeBreakEl0,
        Variant::LiftAgainReplyTest,
        Variant::LentLevelTest,
        Variant::LentNoticeTest,
        Variant::GoneAtOnceTest,
        Variant::CloseTransitWeightTest,
        Variant::ThreadsBudgetWeightTest,
        Variant::ThreadsEventWeightTest,
        Variant::WakeWeightTest,
        Variant::DrainLiftWeightTest,
        Variant::DrainRingTest,
        Variant::WakeRemovesTest,
        Variant::ParkedTopTest,
        Variant::LevelAskStandsTest,
        Variant::BoostRepeatTest,
        Variant::CmdNoDeferTest,
        Variant::CmdStaysParkedTest,
        Variant::CmdNoDueTest,
        Variant::BoostKeepReviewTest,
        Variant::RingEveryRequestTest,
        Variant::RingEqualLevelTest,
        Variant::RaiseBaresLevelTest,
        Variant::EntryNoSkip,
        Variant::EntryNoDeadline,
        Variant::EntryNoWindow,
    ];

    fn feature(self) -> Option<&'static str> {
        match self {
            Variant::Normal => None,
            Variant::Test => Some("ktest"),
            Variant::Baseline => Some("baseline"),
            Variant::Trace => Some("trace-test"),
            Variant::TraceNormal => Some("trace"),
            Variant::TestIcount => Some("icount"),
            Variant::TestEl0 => Some("ktest,el0-half"),
            Variant::BaselineEl0 => Some("baseline,el0-half"),
            Variant::TraceEl0 => Some("trace-test,el0-half"),
            Variant::TestIcountEl0 => Some("icount,el0-half"),
            Variant::Stamps => Some("stamps"),
            Variant::StampsDetail => Some("stamps-detail"),
            Variant::TestIcountStamps => Some("icount,stamps"),
            Variant::TestIcountStampsEl0 => Some("icount,stamps,el0-half"),
            Variant::TestDetail => Some("icount,stamps-detail"),
            Variant::TestDetailEl0 => Some("icount,stamps-detail,el0-half"),
            Variant::StampsPc => Some("stamps-pc"),
            Variant::StampsPcAddress => Some("break-pc-address"),
            Variant::StampsPcNoJitter => Some("break-pc-no-jitter"),
            Variant::StampsPcCatchUp => Some("break-pc-catch-up"),
            Variant::TextBreak => Some("break-pc-text"),
            Variant::TestIcountStampsPc => Some("icount,stamps-pc"),
            Variant::TestIcountStampsPcEl0 => Some("icount,stamps-pc,el0-half"),
            Variant::TestStampsPc => Some("ktest,stamps-pc"),
            Variant::TestStampsPcEl0 => Some("ktest,stamps-pc,el0-half"),
            Variant::FaultProbe => Some("fault-probe"),
            Variant::OverflowProbe => Some("overflow-probe"),
            Variant::CpuOnRefused => Some("cpu-on-refused"),
            Variant::CpuCheckProbe => Some("cpu1-check-probe"),
            Variant::TestCmdSkip => Some("ktest,break-cmd-skip"),
            Variant::TestReclaimSpaces => Some("ktest,break-reclaim-spaces"),
            Variant::TestFpSwitchSkipped => Some("ktest,break-fp-switch-skipped"),
            Variant::TestRedistWindow => Some("ktest,break-redist-window"),
            Variant::TestCpuTopBit => Some("ktest,break-cpu-top-bit"),
            Variant::TestWaitTopBitEl0 => Some("ktest,el0-half,break-wait-top-bit"),
            Variant::CpuOverflowProbe => Some("cpu1-overflow-probe"),
            Variant::CpuGuardProbe => Some("cpu1-guard-probe"),
            Variant::CpuGuardName => Some("cpu1-guard-probe,break-guard-name"),
            Variant::CpuStackRefused => Some("cpu-stack-refused"),
            Variant::TestCpuGuard => Some("ktest,break-cpu-guard"),
            Variant::ConsoleProbe => Some("console-probe"),
            Variant::ConsoleNoPortLock => Some("break-port-lock"),
            Variant::WindowProbe => Some("window-probe"),
            Variant::WindowNoBlockCheck => Some("break-block-check"),
            Variant::WindowBreakOneSection => Some("break-one-section"),
            Variant::WindowNoAliveCheck => Some("break-alive-check"),
            Variant::WindowNoSpawnCheck => Some("break-spawn-check"),
            Variant::AsidProbe => Some("asid-probe"),
            Variant::AsidNoReserved => Some("break-asid-reserved"),
            Variant::AsidNoFlush => Some("break-asid-flush"),
            Variant::AsidNoAside => Some("break-asid-aside"),
            Variant::AsidEarly => Some("break-asid-retire"),
            Variant::UnmapLocal => Some("break-unmap-local"),
            Variant::AsidProbe3 => Some("asid-probe-3"),
            Variant::SmpMeasure => Some("smp-measure"),
            Variant::SmpChecks => Some("obj-checks"),
            Variant::ReadyGap => Some("ready-gap"),
            Variant::IdlePoll => Some("idle-poll"),
            Variant::NoIdlePoll => Some("no-idle-poll"),
            Variant::SmpMeasureNoPoll => Some("smp-measure,no-idle-poll"),
            Variant::IdleProbe => Some("idle-probe"),
            Variant::IdleNoBell => Some("break-idle-bell"),
            Variant::IdleNoDrain => Some("break-idle-drain"),
            Variant::IdleNoIrq => Some("break-idle-irq"),
            Variant::EarlyMarks => Some("early-marks"),
            Variant::Pi5Marks => Some("early-marks-pl011,stop-reset,rp1-usb-window"),
            Variant::Pi5 => Some("stop-reset,rp1-usb-window"),
            Variant::ItsProbe => Some("its-page-64k,its-nonshare"),
            Variant::ItsProbeKeepPieces => Some("its-page-64k,its-nonshare,keep-pieces"),
            Variant::TestIcountItsSlow => Some("icount,its-slow"),
            Variant::TestIcountItsLoop => Some("icount,its-slow,break-its-loop"),
            Variant::TestItsWaitNoPoll => Some("ktest,its-slow,break-its-wait-no-poll"),
            Variant::TestItsMappedReads => Some("ktest,break-its-mapped-reads"),
            Variant::TestItsMappedTrustsSent => Some("ktest,break-its-mapped-trusts-sent"),
            Variant::TestLpiGateOpen => Some("ktest,break-lpi-gate-open"),
            Variant::TestLpiGateOpenEl0 => Some("ktest,el0-half,break-lpi-gate-open"),
            Variant::TestLpiGateBoundOnly => Some("ktest,break-lpi-gate-bound-only"),
            Variant::TestLpiGateBoundOnlyEl0 => Some("ktest,el0-half,break-lpi-gate-bound-only"),
            Variant::TestLpiGateHandOffEl0 => Some("ktest,el0-half,break-lpi-gate-hand-off"),
            Variant::LpiGatePriority => Some("break-lpi-gate-priority"),
            Variant::LpiGateMask => Some("break-lpi-gate-mask"),
            Variant::TestWindowWcIgnored => Some("ktest,break-window-wc-ignored"),
            Variant::TestWindowWcConsole => Some("ktest,break-window-wc-console"),
            Variant::TestDmaPinNoRef => Some("ktest,break-dma-pin-no-ref"),
            Variant::TestDmaPinWindow => Some("ktest,break-dma-pin-window"),
            Variant::TestDmaPinTwice => Some("ktest,break-dma-pin-twice"),
            Variant::WdogNoCheckTest => Some("ktest,break-watchdog-no-check"),
            Variant::WdogFeedIgnoredTest => Some("ktest,break-watchdog-feed-ignored"),
            Variant::WdogNoSuspectTest => Some("ktest,break-watchdog-no-suspect"),
            Variant::WdogNoLastTest => Some("ktest,break-watchdog-no-last"),
            Variant::WdogFeedRevivesTest => Some("ktest,break-watchdog-feed-revives"),
            Variant::WdogNoRightTest => Some("ktest,break-watchdog-no-right"),
            Variant::WdogSaysArmedTest => Some("ktest,break-watchdog-says-armed"),
            Variant::WdogOneCpuTest => Some("ktest,break-watchdog-one-cpu"),
            Variant::WdogDecideOnlyTest => Some("ktest,el0-half,break-watchdog-decide-only"),
            Variant::WdogPanicOffBreak => Some("break-watchdog-panic-off"),
            Variant::WdogPanicResetBreak => Some("break-watchdog-panic-reset"),
            Variant::WdogOffIgnoredBreak => Some("break-watchdog-off-ignored"),
            Variant::WdogStuckReport => Some("wdog-stuck-report"),
            Variant::WdogStuckNoLastBreak => Some("wdog-stuck-report,break-watchdog-no-last"),
            Variant::WdogNoDecideBreak => Some("break-watchdog-no-decide"),
            Variant::WdogSecondPanic => Some("wdog-second-panic"),
            Variant::WdogSecondResetsBreak => {
                Some("wdog-second-panic,break-watchdog-second-resets")
            }
            Variant::WdogExceptionReport => Some("wdog-second-panic,wdog-exception-report"),
            Variant::WdogPanickingFirstBreak => {
                Some("wdog-second-panic,wdog-exception-report,break-watchdog-panicking-first")
            }
            Variant::TestRefundAfterQuota => Some("ktest,break-refund-after-quota"),
            Variant::TestRefundTwice => Some("ktest,break-refund-twice"),
            Variant::TestSuspendContinuation => Some("ktest,break-suspend-continuation"),
            Variant::TestShellLevel => Some("ktest,break-shell-level"),
            Variant::TestSecondarySctlr => Some("ktest,break-secondary-sctlr"),
            Variant::TestLazyRights => Some("ktest,break-lazy-rights"),
            Variant::TestDebug(i) => Some(debug_breaks::DEBUG_BREAKS[usize::from(i)].0),
            Variant::TestLazyForeignMap => Some("ktest,break-lazy-foreign-map"),
            Variant::TestLazyNoAccess => Some("ktest,break-lazy-no-access"),
            Variant::TestProtectAbandonNew => Some("ktest,break-protect-abandon-new"),
            Variant::TestLazyNoZero => Some("ktest,el0-half,break-lazy-no-zero"),
            Variant::TestLazyChargeTwice => Some("ktest,el0-half,break-lazy-charge-twice"),
            Variant::TestLazyOffset => Some("ktest,el0-half,break-lazy-offset"),
            Variant::TestLazyStaleAccess => Some("ktest,el0-half,break-lazy-stale-access"),
            Variant::TestLazyNoBusy => Some("ktest,el0-half,break-lazy-no-busy"),
            Variant::TestLazyNoAlive => Some("ktest,el0-half,break-lazy-no-alive"),
            Variant::TestLazyEndedFault => Some("ktest,el0-half,break-lazy-ended-fault"),
            Variant::TestLazyPairTaken => Some("ktest,el0-half,break-lazy-pair-taken"),
            Variant::TestLazyUnmapKeeps => Some("ktest,el0-half,break-lazy-unmap-keeps"),
            Variant::TestLazyFailRefund => Some("ktest,el0-half,break-lazy-fail-refund"),
            Variant::TestMapOneSection => Some("ktest,break-map-one-section"),
            Variant::TestIcountMapLazyPortion => Some("icount,break-map-lazy-portion"),
            Variant::TestIcountMapLazyPortionEl0 => Some("icount,break-map-lazy-portion,el0-half"),
            Variant::TestMapLateBuffers => Some("ktest,break-map-late-buffers"),
            Variant::AckReads => Some("break-its-mapped-reads"),
            Variant::LpiBatchOne => Some("lpi-batch-one"),
            Variant::LpiBatchOneWide => Some("lpi-window-1ms"),
            Variant::TestIcountItsSlowEl0 => Some("icount,its-slow,el0-half"),
            Variant::TestIcountItsLoopEl0 => Some("icount,its-slow,break-its-loop,el0-half"),
            Variant::ItsInt => Some("its-int"),
            Variant::ItsIntBreak => Some("break-its-int-collection"),
            Variant::ItsDrop => Some("its-int-drop"),
            Variant::ItsDropIgnore => Some("break-its-selftest-ignore"),
            Variant::ItsLate => Some("its-int-late"),
            Variant::ItsPreset => Some("its-lpis-preset"),
            Variant::ItsPresetBreak => Some("break-its-keep-firmware-lpis"),
            Variant::ItsIntAlign4k => Some("its-int,break-its-align-4k"),
            Variant::SeedNoWipe => Some("ktest,break-seed-wipe"),
            Variant::IdentityNoWipe => Some("ktest,break-identity-wipe"),
            Variant::TreeCopyEarly => Some("break-tree-copy-early"),
            Variant::BootLogBreak => Some("break-boot-log"),
            Variant::KeepPieces => Some("keep-pieces"),
            Variant::BudgetOff => Some("break-budget-off"),
            Variant::BudgetSlotKeeps => Some("break-budget-slot-keeps"),
            Variant::BudgetRefill => Some("break-budget-refill"),
            Variant::BudgetKeepLevel => Some("break-budget-keep-level"),
            Variant::BudgetNoFree => Some("ktest,break-budget-no-free"),
            Variant::BudgetChildFree => Some("ktest,break-budget-child-free"),
            Variant::BudgetForgiveLoan => Some("break-budget-forgive-loan"),
            Variant::BudgetForgiveDebt => Some("break-budget-forgive-debt"),
            Variant::BudgetNoQueueLift => Some("break-budget-no-queue-lift"),
            Variant::BudgetNoQueueLiftTest => Some("ktest,break-budget-no-queue-lift"),
            Variant::ReplyReceiveSplitTest => Some("ktest,break-reply-receive-split"),
            Variant::BudgetOverrunSilent => Some("break-budget-overrun-silent"),
            Variant::BudgetOverrunSilentTest => Some("ktest,break-budget-overrun-silent"),
            Variant::BudgetBlockedNoEventTest => Some("ktest,break-budget-blocked-no-event"),
            Variant::RequeueNoHolderLiftTest => Some("ktest,break-requeue-no-holder-lift"),
            Variant::QueueExpectDemotedOnlyTest => Some("ktest,break-queue-expect-demoted-only"),
            Variant::OweNoPayerTest => Some("ktest,break-owe-no-payer"),
            Variant::ReliftReceiverTest => Some("ktest,break-relift-receiver"),
            Variant::UnboostKeepsClientTest => Some("ktest,break-unboost-keeps-client"),
            Variant::ReplenishKeepsLevelTest => Some("ktest,break-replenish-keeps-level"),
            Variant::ReviewKeepsLoanTest => Some("ktest,break-review-keeps-loan"),
            Variant::PayerNotPassedTest => Some("ktest,break-payer-not-passed"),
            Variant::RequestHolderNoPayerTest => Some("ktest,break-request-holder-no-payer"),
            Variant::PayerOverServingTest => Some("ktest,break-payer-over-serving"),
            Variant::ReliftUnderNoticeTest => Some("ktest,break-relift-under-notice"),
            Variant::AskerNoPayerTest => Some("ktest,break-asker-no-payer"),
            Variant::AskerNotNextTest => Some("ktest,break-asker-not-next"),
            Variant::PassPayerNoAskerTest => Some("ktest,break-pass-payer-no-asker"),
            Variant::LiftNoRiseTest => Some("ktest,break-lift-no-rise"),
            Variant::FireLiftWeightTest => Some("ktest,break-fire-lift-weight"),
            Variant::StintVisitBreak => Some("break-stint-visit"),
            Variant::BudgetUnbindKeepsTest => Some("ktest,break-budget-unbind-keeps"),
            Variant::NoticeHolderKeepsTest => Some("ktest,break-notice-holder-keeps"),
            Variant::ReplyReceiveCopyTest => Some("ktest,break-reply-receive-copy"),
            Variant::NoticePayerNoneTest => Some("ktest,break-notice-payer-none"),
            Variant::BudgetUnbindNoChargeTest => Some("ktest,break-budget-unbind-no-charge"),
            Variant::BudgetUnbindKeepsEventTest => Some("ktest,break-budget-unbind-keeps-event"),
            Variant::BudgetExitNoChargeTest => Some("ktest,break-budget-exit-no-charge"),
            Variant::BudgetExitForgetsTest => Some("ktest,break-budget-exit-forgets"),
            Variant::BudgetEventKeepsLevelTest => Some("ktest,break-budget-event-keeps-level"),
            Variant::BudgetEventKeepsLevelEl0 => {
                Some("ktest,el0-half,break-budget-event-keeps-level")
            }
            Variant::LiftAgainNoticeTest => Some("ktest,break-relift-notice"),
            Variant::LiftAgainReplyTest => Some("ktest,break-relift-reply"),
            Variant::LiftAgainNotice => Some("break-relift-notice"),
            Variant::LiftAgainReply => Some("break-relift-reply"),
            Variant::LogSeenBreak => Some("break-log-seen"),
            Variant::LogWakeBreakTest => Some("ktest,break-log-wake"),
            Variant::LogPostInCallBreakTest => Some("ktest,break-log-post-in-call"),
            Variant::LogPostBreak => Some("break-log-post"),
            Variant::LogWakeBreakEl0 => Some("ktest,el0-half,break-log-wake"),
            Variant::LentLevelTest => Some("ktest,break-lent-level"),
            Variant::LentNoticeTest => Some("ktest,break-lent-notice"),
            Variant::GoneAtOnceTest => Some("ktest,break-gone-at-once"),
            Variant::CloseTransitWeightTest => Some("icount,break-close-transit-weight"),
            Variant::ThreadsBudgetWeightTest => Some("icount,break-threads-budget-weight"),
            Variant::ThreadsEventWeightTest => Some("icount,break-threads-event-weight"),
            Variant::WakeWeightTest => Some("icount,break-wake-weight"),
            Variant::DrainLiftWeightTest => Some("icount,break-drain-lift-weight"),
            Variant::DrainRingTest => Some("icount,break-drain-ring"),
            Variant::WakeRemovesTest => Some("icount,break-budget-wake-removes"),
            Variant::ParkedTopTest => Some("ktest,break-parked-top"),
            Variant::LevelAskStandsTest => Some("ktest,break-level-ask-stands"),
            Variant::BoostRepeatTest => Some("ktest,break-boost-repeat"),
            Variant::CmdNoDeferTest => Some("ktest,break-cmd-no-defer"),
            Variant::CmdStaysParkedTest => Some("ktest,break-cmd-stays-parked"),
            Variant::CmdNoDueTest => Some("ktest,break-cmd-no-due"),
            Variant::BoostKeepReviewTest => Some("ktest,break-boost-keep-review"),
            Variant::RingEveryRequestTest => Some("ktest,break-ring-every-request"),
            Variant::RingEqualLevelTest => Some("ktest,break-ring-equal-level"),
            Variant::RaiseBaresLevelTest => Some("ktest,break-raise-bares-level"),
            Variant::EntryNoSkip => Some("keep-pieces,break-entry-no-skip"),
            Variant::EntryNoDeadline => Some("keep-pieces,break-entry-no-deadline"),
            Variant::EntryNoWindow => Some("keep-pieces,break-entry-no-window"),
        }
    }

    /// The variant that runs the EL0 tests of this kind of test build, which
    /// the build itself leaves out (kernel feature `el0-half`).
    fn el0_half(self) -> Option<Variant> {
        match self {
            Variant::Test => Some(Variant::TestEl0),
            Variant::Baseline => Some(Variant::BaselineEl0),
            Variant::Trace => Some(Variant::TraceEl0),
            Variant::TestIcount => Some(Variant::TestIcountEl0),
            Variant::TestIcountStamps => Some(Variant::TestIcountStampsEl0),
            Variant::TestDetail => Some(Variant::TestDetailEl0),
            Variant::TestIcountStampsPc => Some(Variant::TestIcountStampsPcEl0),
            Variant::TestStampsPc => Some(Variant::TestStampsPcEl0),
            Variant::TestIcountItsSlow => Some(Variant::TestIcountItsSlowEl0),
            Variant::TestIcountItsLoop => Some(Variant::TestIcountItsLoopEl0),
            Variant::TestIcountMapLazyPortion => Some(Variant::TestIcountMapLazyPortionEl0),
            _ => None,
        }
    }

    fn stem(self) -> &'static str {
        match self {
            Variant::Normal => "stafeto",
            Variant::Test => "stafeto-ktest",
            Variant::Baseline => "stafeto-baseline",
            Variant::Trace => "stafeto-trace",
            Variant::TraceNormal => "stafeto-trace-normal",
            Variant::TestIcount => "stafeto-ktest-icount",
            Variant::TestEl0 => "stafeto-ktest-el0",
            Variant::BaselineEl0 => "stafeto-baseline-el0",
            Variant::TraceEl0 => "stafeto-trace-el0",
            Variant::TestIcountEl0 => "stafeto-ktest-icount-el0",
            Variant::Stamps => "stafeto-stamps",
            Variant::StampsDetail => "stafeto-stamps-detail",
            Variant::TestIcountStamps => "stafeto-ktest-icount-stamps",
            Variant::TestIcountStampsEl0 => "stafeto-ktest-icount-stamps-el0",
            Variant::TestDetail => "stafeto-ktest-icount-detail",
            Variant::TestDetailEl0 => "stafeto-ktest-icount-detail-el0",
            Variant::StampsPc => "stafeto-stamps-pc",
            Variant::StampsPcAddress => "stafeto-stamps-pc-address",
            Variant::StampsPcNoJitter => "stafeto-stamps-pc-no-jitter",
            Variant::StampsPcCatchUp => "stafeto-stamps-pc-catch-up",
            Variant::TextBreak => "stafeto-text-break",
            Variant::TestIcountStampsPc => "stafeto-ktest-icount-stamps-pc",
            Variant::TestIcountStampsPcEl0 => "stafeto-ktest-icount-stamps-pc-el0",
            Variant::TestStampsPc => "stafeto-ktest-stamps-pc",
            Variant::TestStampsPcEl0 => "stafeto-ktest-stamps-pc-el0",
            Variant::FaultProbe => "stafeto-probe",
            Variant::OverflowProbe => "stafeto-overflow",
            Variant::CpuOnRefused => "stafeto-cpu-on",
            Variant::CpuCheckProbe => "stafeto-cpu-check",
            Variant::TestCmdSkip => "stafeto-ktest-cmd-skip",
            Variant::TestReclaimSpaces => "stafeto-ktest-reclaim-spaces",
            Variant::TestFpSwitchSkipped => "stafeto-ktest-fp-switch-skipped",
            Variant::TestRedistWindow => "stafeto-ktest-redist-window",
            Variant::TestCpuTopBit => "stafeto-ktest-cpu-top-bit",
            Variant::TestWaitTopBitEl0 => "stafeto-ktest-wait-top-bit-el0",
            Variant::CpuOverflowProbe => "stafeto-cpu-overflow",
            Variant::CpuGuardProbe => "stafeto-cpu-guard",
            Variant::CpuGuardName => "stafeto-cpu-guard-name",
            Variant::CpuStackRefused => "stafeto-cpu-stack",
            Variant::TestCpuGuard => "stafeto-ktest-cpu-guard",
            Variant::ConsoleProbe => "stafeto-console",
            Variant::ConsoleNoPortLock => "stafeto-console-no-lock",
            Variant::WindowProbe => "stafeto-window",
            Variant::WindowNoBlockCheck => "stafeto-window-no-block",
            Variant::WindowBreakOneSection => "stafeto-window-split",
            Variant::WindowNoAliveCheck => "stafeto-window-no-alive",
            Variant::WindowNoSpawnCheck => "stafeto-window-no-spawn",
            Variant::AsidProbe => "stafeto-asid",
            Variant::AsidNoReserved => "stafeto-asid-no-reserved",
            Variant::AsidNoFlush => "stafeto-asid-no-flush",
            Variant::AsidNoAside => "stafeto-asid-no-aside",
            Variant::AsidEarly => "stafeto-asid-early",
            Variant::UnmapLocal => "stafeto-unmap-local",
            Variant::AsidProbe3 => "stafeto-asid-3",
            Variant::SmpMeasure => "stafeto-smp-measure",
            Variant::SmpChecks => "stafeto-smp-checks",
            Variant::ReadyGap => "stafeto-ready-gap",
            Variant::IdlePoll => "stafeto-idle-poll",
            Variant::NoIdlePoll => "stafeto-no-idle-poll",
            Variant::SmpMeasureNoPoll => "stafeto-smp-measure-no-poll",
            Variant::IdleProbe => "stafeto-idle-probe",
            Variant::IdleNoBell => "stafeto-idle-no-bell",
            Variant::IdleNoDrain => "stafeto-idle-no-drain",
            Variant::IdleNoIrq => "stafeto-idle-no-irq",
            Variant::EarlyMarks => "stafeto-early-marks",
            Variant::Pi5Marks => "stafeto-pi5-marks",
            Variant::Pi5 => "stafeto-pi5",
            Variant::ItsProbe => "stafeto-its-probe",
            Variant::ItsProbeKeepPieces => "stafeto-its-probe-keep-pieces",
            Variant::TestIcountItsSlow => "stafeto-ktest-icount-its-slow",
            Variant::TestIcountItsLoop => "stafeto-ktest-icount-its-loop",
            Variant::TestItsWaitNoPoll => "stafeto-ktest-its-wait-no-poll",
            Variant::TestItsMappedReads => "stafeto-ktest-its-mapped-reads",
            Variant::TestItsMappedTrustsSent => "stafeto-ktest-its-mapped-trusts-sent",
            Variant::TestLpiGateOpen => "stafeto-ktest-lpi-gate-open",
            Variant::TestLpiGateOpenEl0 => "stafeto-ktest-lpi-gate-open-el0",
            Variant::TestLpiGateBoundOnly => "stafeto-ktest-lpi-gate-bound-only",
            Variant::TestLpiGateBoundOnlyEl0 => "stafeto-ktest-lpi-gate-bound-only-el0",
            Variant::TestLpiGateHandOffEl0 => "stafeto-ktest-lpi-gate-hand-off-el0",
            Variant::LpiGatePriority => "stafeto-lpi-gate-priority",
            Variant::LpiGateMask => "stafeto-lpi-gate-mask",
            Variant::TestWindowWcIgnored => "stafeto-ktest-window-wc-ignored",
            Variant::TestWindowWcConsole => "stafeto-ktest-window-wc-console",
            Variant::TestDmaPinNoRef => "stafeto-ktest-dma-pin-no-ref",
            Variant::TestDmaPinWindow => "stafeto-ktest-dma-pin-window",
            Variant::TestDmaPinTwice => "stafeto-ktest-dma-pin-twice",
            Variant::WdogNoCheckTest => "stafeto-ktest-wdog-no-check",
            Variant::WdogFeedIgnoredTest => "stafeto-ktest-wdog-feed-ignored",
            Variant::WdogNoSuspectTest => "stafeto-ktest-wdog-no-suspect",
            Variant::WdogNoLastTest => "stafeto-ktest-wdog-no-last",
            Variant::WdogFeedRevivesTest => "stafeto-ktest-wdog-feed-revives",
            Variant::WdogNoRightTest => "stafeto-ktest-wdog-no-right",
            Variant::WdogSaysArmedTest => "stafeto-ktest-wdog-says-armed",
            Variant::WdogOneCpuTest => "stafeto-ktest-wdog-one-cpu",
            Variant::WdogDecideOnlyTest => "stafeto-ktest-wdog-decide-only",
            Variant::WdogPanicOffBreak => "stafeto-wdog-panic-off",
            Variant::WdogPanicResetBreak => "stafeto-wdog-panic-reset",
            Variant::WdogOffIgnoredBreak => "stafeto-wdog-off-ignored",
            Variant::WdogStuckReport => "stafeto-wdog-stuck-report",
            Variant::WdogStuckNoLastBreak => "stafeto-wdog-stuck-no-last",
            Variant::WdogNoDecideBreak => "stafeto-wdog-no-decide",
            Variant::WdogSecondPanic => "stafeto-wdog-second-panic",
            Variant::WdogSecondResetsBreak => "stafeto-wdog-second-resets",
            Variant::WdogExceptionReport => "stafeto-wdog-exception-report",
            Variant::WdogPanickingFirstBreak => "stafeto-wdog-panicking-first",
            Variant::TestRefundAfterQuota => "stafeto-ktest-refund-after-quota",
            Variant::TestRefundTwice => "stafeto-ktest-refund-twice",
            Variant::TestSuspendContinuation => "stafeto-ktest-suspend-continuation",
            Variant::TestShellLevel => "stafeto-ktest-shell-level",
            Variant::TestSecondarySctlr => "stafeto-ktest-secondary-sctlr",
            Variant::TestLazyRights => "stafeto-ktest-lazy-rights",
            Variant::TestLazyForeignMap => "stafeto-ktest-lazy-foreign-map",
            Variant::TestDebug(i) => debug_breaks::DEBUG_BREAKS[usize::from(i)].1,
            Variant::TestLazyNoAccess => "stafeto-ktest-lazy-no-access",
            Variant::TestProtectAbandonNew => "stafeto-ktest-protect-abandon-new",
            Variant::TestLazyNoZero => "stafeto-ktest-lazy-no-zero",
            Variant::TestLazyChargeTwice => "stafeto-ktest-lazy-charge-twice",
            Variant::TestLazyOffset => "stafeto-ktest-lazy-offset",
            Variant::TestLazyStaleAccess => "stafeto-ktest-lazy-stale-access",
            Variant::TestLazyNoBusy => "stafeto-ktest-lazy-no-busy",
            Variant::TestLazyNoAlive => "stafeto-ktest-lazy-no-alive",
            Variant::TestLazyEndedFault => "stafeto-ktest-lazy-ended-fault",
            Variant::TestLazyPairTaken => "stafeto-ktest-lazy-pair-taken",
            Variant::TestLazyUnmapKeeps => "stafeto-ktest-lazy-unmap-keeps",
            Variant::TestLazyFailRefund => "stafeto-ktest-lazy-fail-refund",
            Variant::TestMapOneSection => "stafeto-ktest-map-one-section",
            Variant::TestIcountMapLazyPortion => "stafeto-ktest-icount-map-lazy-portion",
            Variant::TestIcountMapLazyPortionEl0 => "stafeto-ktest-icount-map-lazy-portion-el0",
            Variant::TestMapLateBuffers => "stafeto-ktest-map-late-buffers",
            Variant::AckReads => "stafeto-ack-reads",
            Variant::LpiBatchOne => "stafeto-lpi-batch-one",
            Variant::LpiBatchOneWide => "stafeto-lpi-batch-one-1ms",
            Variant::TestIcountItsSlowEl0 => "stafeto-ktest-icount-its-slow-el0",
            Variant::TestIcountItsLoopEl0 => "stafeto-ktest-icount-its-loop-el0",
            Variant::ItsInt => "stafeto-its-int",
            Variant::ItsIntBreak => "stafeto-its-int-break",
            Variant::ItsDrop => "stafeto-its-drop",
            Variant::ItsDropIgnore => "stafeto-its-drop-ignore",
            Variant::ItsLate => "stafeto-its-late",
            Variant::ItsPreset => "stafeto-its-preset",
            Variant::ItsPresetBreak => "stafeto-its-preset-break",
            Variant::ItsIntAlign4k => "stafeto-its-int-align4k",
            Variant::SeedNoWipe => "stafeto-ktest-seed-no-wipe",
            Variant::IdentityNoWipe => "stafeto-ktest-identity-no-wipe",
            Variant::TreeCopyEarly => "stafeto-tree-copy-early",
            Variant::BootLogBreak => "stafeto-boot-log-break",
            Variant::KeepPieces => "stafeto-keep-pieces",
            Variant::BudgetOff => "stafeto-budget-off",
            Variant::BudgetSlotKeeps => "stafeto-budget-slot-keeps",
            Variant::BudgetRefill => "stafeto-budget-refill",
            Variant::BudgetKeepLevel => "stafeto-budget-keep-level",
            Variant::BudgetNoFree => "stafeto-budget-no-free",
            Variant::BudgetChildFree => "stafeto-budget-child-free",
            Variant::BudgetForgiveLoan => "stafeto-budget-forgive-loan",
            Variant::BudgetForgiveDebt => "stafeto-budget-forgive-debt",
            Variant::BudgetNoQueueLift => "stafeto-budget-no-queue-lift",
            Variant::BudgetNoQueueLiftTest => "stafeto-ktest-budget-no-queue-lift",
            Variant::ReplyReceiveSplitTest => "stafeto-ktest-reply-receive-split",
            Variant::BudgetOverrunSilent => "stafeto-budget-overrun-silent",
            Variant::BudgetOverrunSilentTest => "stafeto-ktest-budget-overrun-silent",
            Variant::BudgetBlockedNoEventTest => "stafeto-ktest-budget-blocked-no-event",
            Variant::RequeueNoHolderLiftTest => "stafeto-ktest-requeue-no-holder-lift",
            Variant::QueueExpectDemotedOnlyTest => "stafeto-ktest-queue-expect-demoted-only",
            Variant::OweNoPayerTest => "stafeto-ktest-owe-no-payer",
            Variant::ReliftReceiverTest => "stafeto-ktest-relift-receiver",
            Variant::UnboostKeepsClientTest => "stafeto-ktest-unboost-keeps-client",
            Variant::ReplenishKeepsLevelTest => "stafeto-ktest-replenish-keeps-level",
            Variant::ReviewKeepsLoanTest => "stafeto-ktest-review-keeps-loan",
            Variant::PayerNotPassedTest => "stafeto-ktest-payer-not-passed",
            Variant::RequestHolderNoPayerTest => "stafeto-ktest-request-holder-no-payer",
            Variant::PayerOverServingTest => "stafeto-ktest-payer-over-serving",
            Variant::ReliftUnderNoticeTest => "stafeto-ktest-relift-under-notice",
            Variant::AskerNoPayerTest => "stafeto-ktest-asker-no-payer",
            Variant::AskerNotNextTest => "stafeto-ktest-asker-not-next",
            Variant::PassPayerNoAskerTest => "stafeto-ktest-pass-payer-no-asker",
            Variant::LiftNoRiseTest => "stafeto-ktest-lift-no-rise",
            Variant::FireLiftWeightTest => "stafeto-ktest-fire-lift-weight",
            Variant::StintVisitBreak => "stafeto-stint-visit-break",
            Variant::BudgetUnbindKeepsTest => "stafeto-ktest-budget-unbind-keeps",
            Variant::NoticeHolderKeepsTest => "stafeto-ktest-notice-holder-keeps",
            Variant::ReplyReceiveCopyTest => "stafeto-ktest-reply-receive-copy",
            Variant::NoticePayerNoneTest => "stafeto-ktest-notice-payer-none",
            Variant::BudgetUnbindNoChargeTest => "stafeto-ktest-unbind-no-charge",
            Variant::BudgetUnbindKeepsEventTest => "stafeto-ktest-unbind-keeps-event",
            Variant::BudgetExitNoChargeTest => "stafeto-ktest-exit-no-charge",
            Variant::BudgetExitForgetsTest => "stafeto-ktest-exit-forgets",
            Variant::BudgetEventKeepsLevelTest => "stafeto-ktest-event-keeps-level",
            Variant::BudgetEventKeepsLevelEl0 => "stafeto-ktest-el0-event-keeps-level",
            Variant::LiftAgainNoticeTest => "stafeto-ktest-relift-notice",
            Variant::LiftAgainReplyTest => "stafeto-ktest-relift-reply",
            Variant::LiftAgainNotice => "stafeto-relift-notice",
            Variant::LiftAgainReply => "stafeto-relift-reply",
            Variant::LogSeenBreak => "stafeto-log-seen-break",
            Variant::LogWakeBreakTest => "stafeto-ktest-log-wake-break",
            Variant::LogPostInCallBreakTest => "stafeto-ktest-log-post-in-call-break",
            Variant::LogPostBreak => "stafeto-log-post-break",
            Variant::LentLevelTest => "stafeto-ktest-lent-level",
            Variant::LentNoticeTest => "stafeto-ktest-lent-notice",
            Variant::GoneAtOnceTest => "stafeto-ktest-gone-at-once",
            Variant::CloseTransitWeightTest => "stafeto-ktest-close-transit-weight",
            Variant::ThreadsBudgetWeightTest => "stafeto-ktest-threads-budget-weight",
            Variant::ThreadsEventWeightTest => "stafeto-ktest-threads-event-weight",
            Variant::WakeWeightTest => "stafeto-ktest-wake-weight",
            Variant::DrainLiftWeightTest => "stafeto-ktest-drain-lift-weight",
            Variant::DrainRingTest => "stafeto-ktest-drain-ring",
            Variant::WakeRemovesTest => "stafeto-ktest-wake-removes",
            Variant::ParkedTopTest => "stafeto-ktest-parked-top",
            Variant::LevelAskStandsTest => "stafeto-ktest-level-ask-stands",
            Variant::BoostRepeatTest => "stafeto-ktest-boost-repeat",
            Variant::CmdNoDeferTest => "stafeto-ktest-cmd-no-defer",
            Variant::CmdStaysParkedTest => "stafeto-ktest-cmd-stays-parked",
            Variant::CmdNoDueTest => "stafeto-ktest-cmd-no-due",
            Variant::BoostKeepReviewTest => "stafeto-ktest-boost-keep-review",
            Variant::RingEveryRequestTest => "stafeto-ktest-ring-every-request",
            Variant::RingEqualLevelTest => "stafeto-ktest-ring-equal-level",
            Variant::RaiseBaresLevelTest => "stafeto-ktest-raise-bares-level",
            Variant::EntryNoSkip => "stafeto-entry-no-skip",
            Variant::EntryNoDeadline => "stafeto-entry-no-deadline",
            Variant::EntryNoWindow => "stafeto-entry-no-window",
            Variant::LogWakeBreakEl0 => "stafeto-ktest-el0-log-wake-break",
        }
    }
}

const USAGE: &str = "usage: cargo xtask <command>

commands:
  build     build the kernel image and the boot image
  run       build and boot in QEMU to the shell (Ctrl-A X quits); with
            --hvf under HVF on a Mac with Apple silicon; with --store a
            disk of 512 MiB, target/store-<image>.img, is attached, and
            --fresh-store makes it new
  kani      check the kcore proofs on the host (see docs/kani.md)
  interleave  check two-CPU protocols and their controls with Loom (docs/verification.md)
  rta       compute service response times by image and CPU (docs/levels.md)
  evidence [--check]  write docs/evidence.md, each real-time claim beside its probe, number
            and deliberate break; --check fails when the page or a row is stale
  test [--jobs N] host tests, then boot checks, the console dialog, init
            tests and kernel tests in QEMU; N boots at a time (half the
            cores by default; 1 runs them one after the other)
  kernel-test [machine [trace|icount|icount-stamps|icount-its-slow|icount-its-loop]] run only the kernel test image in QEMU (512M by default), with the trace events of the kernel in the log with `trace`, under -icount with `icount`, with the time stamps of the kernel in as well with `icount-stamps`, with an ITS that seems slow with `icount-its-slow` (the bounds hold), and with that ITS and a teardown that waits in one portion with `icount-its-loop` (a bound fails)
  init-test [machine] run only the EL0 init test image in QEMU (512M by default)
  gdb       boot in QEMU halted at the first instruction, debugger on :1234
  ci-deep PART  one part of the job deep of ci (datafs-1, datafs-2, datafs-3, crates)
  ci-lint PART  one part of the job lint of ci (programs, kernel)
  crate-breaks [CRATE...]  the deliberate breaks of the other crates fail their host tests
  ci-weights DIR [--write]  report probe medians and plans from saved job logs; update WEIGHTS on request
  ci [--jobs N] formatting, clippy, then everything `test` does, in one pool of N guests
            (6 by default; --group NAME runs one group, --list-run names every check of a full run)
  hvf       boot checks, the console dialog, init tests and kernel tests
            under HVF on a Mac with Apple silicon, on Apple's GICv3 and
            QEMU's GICv2; skips elsewhere
  vz        boot the shell through Apple Virtualization.framework
  rtbench   measure RTOS throughput and timer wakeups on TCG, HVF and VZ;
            with --minutes N, the POSIX scenarios of rtbench 2 on HVF and VZ,
            at the same time or, with --serial, one after the other;
            with --short, one round of them on TCG; with --short --icount, as
            ci runs it, under -icount, where the instructions of S5 stay under
            S5_ICOUNT_MAX; with --marks added, the segments of that path
  svc-break-start-watch  the service tests on an init whose watchdog arms at the REGISTER of a service: `mute`, which hangs before its REGISTER, is never found silent and its test must not pass
  smp-test-breaks  the breaks of the test init itself: the drain check of the place test
            and the timer of a wait channel, each must fail its test, and a test init that
            hangs, which the limit of the run must cut and fail
  smp-console  four CPUs write lines at once, with and without a window over the
            console's port: every line whole, none behind the window; the kernel with
            no lock on the port must fail
  smp-idle-bell  the probe of the bell and the poll of the idle loop (the last
            part of smp-window): 20 000 pairs between idle CPUs, a timer in a
            window, and the three kernels with a break
  rtbench-check [--same-guest OLD=NEW] SESSION... compare the base and head runs of
            at least four alternating sessions (each a directory with `order`,
            `base/`, `head/`, the files rtbench-hvf.txt and rtbench-vz.txt)
            against the limits of epoch 2 (S5 p50, median S5 p99 difference,
            median S10 p50 ratio) and fail naming the rows that are over; `order`
            has to agree with the `uptime before` lines of the runs, and
            --same-guest declares that commit OLD in a file is the guest of NEW
  ext4ro    read an e2fsprogs ext4 image inside the QEMU guest
  ramfs     exercise the RAM file service and descriptors in QEMU
  posix-cancel-input verify cancelled UART reads and cleanup handlers
  posix-cancel-input-vz verify cancelled reads of the Virtio console on Apple VZ
  posix-threads-stat-break the probe of the threads with the retry of the stats left out: the storm of stats on the RAM root must fail
  posix-threads-break-lock-wait a waiter for a lock with deferred entries and a requested one must spin
  posix-threads-break-lock-hook a wait for a lock of the layer that asks which mappings are shared must fault on a second CPU
  posix-threads-spread-breaks the probe of the threads on 2 CPUs with a placement broken on purpose: both must fail
  posix-threads-handler-breaks each wait that forgets a handler run before it blocked must fail its case of the probe of the threads
  posix-threads verify pthread interruption and main-thread exit
  posix-threads-vz run the pthread probe on Apple Virtualization.framework
  posix-threads-hvf run the pthread probe on the host's processor (Hypervisor framework)
  image-gates verify genuine Take and accepted SetId ambiguity
  image-gates-steps measure retained image dispatches under icount
  image-gates-normal-steps measure normal SetId without reply corruption
  loader-abort verify retained file cleanup after genuine exec cancellation
  loader-info verify strict retained image metadata and incoming handle cleanup
  ramfs-gc verify binding progress during queued page reclamation
  loader-abort-steps measure retained cleanup audits at resolver limits
  ramfs-cleanup verify unfinished binding cleanup with a foreign holder
  posix-files verify authentic file identity and byte path proofs
  posix-files-steps measure full RAM dispatches across credential refresh
  posix-data-steps measure paid data cleanup and full mapping dispatches
  posix-abi run a C main against Rust POSIX and verify thread-local errno
  posix-abi-strict the POSIX image of posix-abi built with debug assertions must boot with no panic
  posix-input verify file progress during blocking console reads
  posix-input-vz verify file progress during Virtio console reads on Apple VZ
  posix-interrupt verify live IPC interruption and Rust POSIX EINTR on UART
  posix-interrupt-vz verify live IPC interruption on the Virtio console on Apple VZ
  console-restart-vz crash the Virtio console's driver on Apple VZ; init stops the
            device and restarts it
  clock-vz  check that the clock starts at the time vz-run writes into the image;
  console-early-exit-vz end the Virtio console's driver before it decodes its BARs;
            init stops the function and restarts it
  posix-shared verify cross-thread Rust POSIX file and directory state
  relibc    build relibc for stafeto from the fork at its pinned commit
            (tools/build-relibc.py) into target/relibc/sysroot; with
            STAFETO_RELIBC_LOCAL=<clone> from the committed HEAD of a local
            clone of the fork (local work only: ci and releases refuse it)
  libcxx    build libc++, libc++abi and libunwind for stafeto against relibc
            (tools/build-libcxx.py) into target/libcxx
  cxx-probe run a C++ program on relibc with libc++ in QEMU: exceptions through
            five frames and a C frame, RTTI, threads, thread_local destructors, waits
            by address, iostreams, locales, static constructors and terminate
  mesa      build Mesa's EGL and OpenGL ES on the softpipe driver for stafeto against
            relibc and libc++ (tools/build-mesa.py) into target/mesa
  weston    build libffi, libwayland, libxkbcommon, pixman for POSIX programs and weston with its
            clients for stafeto against relibc (tools/build-{libffi,wayland,xkbcommon,pixman,weston}.py)
            into target/{libffi,wayland,xkbcommon,pixman-posix,weston}; the host only, no guest run
  mesa-reference build the same Mesa for Linux and run the cube on it, then compare its ten CRCs
            with the ones gles-pbuffer expects (tools/build-mesa-reference.py; arm64 Linux only,
            as on the runners of probe.yml)
  deqp [SET|MODULE|all|smoke|smoke-select]...  build the test framework dEQP of VK-GL-CTS for
            stafeto (tools/build-deqp.py) into target/deqp, then run the sets of cases in QEMU
            in batches of 200, restarting the program after a crash, print their counts and
            compare each with its baseline of Linux (tests/deqp/baseline) and the departures
            (tests/deqp/departures.txt); no argument runs egl.info and egl.context, smoke the
            cases of tests/deqp/smoke.txt (docs/deqp.md)
  deqp-reference SET|MODULE|all... [--write] [--no-build] [--provisional TEXT]  build the same
            Mesa and dEQP for Linux (tools/build-deqp-reference.py), run the sets there and write
            their baselines to target/deqp-reference/baseline and to the log (arm64 Linux only,
            as on the runners of probe.yml)
  gles-pbuffer run a cube on Mesa's softpipe in QEMU, with no compositor: ten frames
            drawn into a pbuffer, read back, and their CRCs
  gles-window run the cube in a window of the composition service in QEMU: the API checks of the
            platform of EGL (the format, the handles, a second surface, a swap in a forked child,
            two threads), six frames swapped into a window of 160 by 160, QEMU's screenshot
            compared with the CRC the program prints at two of them
  gles-probe [pbuffer|scene|steps|load [--hvf]] the probe of the graphics of Mesa (ci runs it): the cube into a
            pbuffer; then the scene (apps/wfc-demo --gles) that shows the cube of EGL and the field
            of 64 instanced cubes of OpenGL ES 3 in windows, with QEMU's screenshots compared with the
            CRCs the programs print and with the host's frame of the scene that turns the cube's
            window by 90 degrees and scales it by one half; then the same scene under -icount
  relibc-hello run the first C program on relibc over the Rust POSIX layer
  smp-speedup [--gate] time one compute work on one thread and on one per CPU, on 1 and 2 CPUs (stafeto#1289)
  smp-speedup-efi CPUS the same on CPUS CPUs from the disk of the EFI loader, as EC2 boots it
  smp-speedup-efi read FILE CPUS
                      judge the console of a real machine: at least 0.75 of one thread for each CPU
  smp-speedup-hvf [--gate] the same on the host's processor, on 1, 2 and 4 CPUs
  relibc-threads [break-create-waits-child | breaks | break-timer-gone | break-timer-section] run relibc's pthreads, waits, cancellation and signals
  core FILE [--exe ELF] [--pid N] [--batch]
            open the core file of a crashed program, or the dump in a log of the
            console, in lldb or gdb with its symbols (docs/crash-core.md)
  core-probe [breaks]  crash C programs and open their cores on the host
  sched-load [build|1|2]
            a control loop and an SSH echo while a package is installed, on HVF (#1569)
  sched-recipe a control loop at SCHED_FIFO 32 beside busy ordinary threads and programs, under load
  sporadic-probe SCHED_SPORADIC in 0.5.0 through relibc and the layer: refused for root and for a user
            over the Rust POSIX layer
  posix-el2  run the probes of POSIX processes, mprotect and interrupted IPC on the
            Cortex-A53 with the kernel entered at EL2 (as ci does)
  libc-so    build libc.so and the dynamic programs of its probe
            (tools/build-libc-so.py) into target/libc-so
  libc-names compare the names libc.so exports with tools/libc-so-names.txt; --update writes the list
  build-kit DIR  make a relocatable C and Rust toolchain kit in a new directory
  kit-probe [break-tls-gap]  build offline with a relocated kit and run the programs in QEMU (static programs with thread-locals aligned to 64 and 128 included); the break keeps relibc's gap between the thread pointer and the TLS block at 16, needs STAFETO_RELIBC_LOCAL, and must fail those two programs alone
  posix-so   run the dynamic programs of tests/posix-so on libc.so
  posix-so tls-break   the same with a loader that puts libc.so's TLS over the program's: the programs with thread-locals must fail
  posix-so tls-mark    the same with a libc.so without the mark of two templates: the loader must refuse the programs with thread-locals
  posix-map  verify mmap, munmap, mprotect, madvise and the faults of unmapped pages
  posix-resources verify account files, limits, groups and descriptor exec
  posix-math   verify scalar math, binary128 and thread floating-point state
  posix-park verify that waits survive a park for the stop of a fork
  posix-fifo verify named FIFO creation, rendezvous, independent opens and inheritance
  posix-fifo-steps measure named FIFO service dispatches under icount
  posix-sync verify RAM synchronization, descriptor types and cancellation
  posix-spawn-churn verify 1100 consecutive spawn/reap operations in a small image
  posix-shares verify that the share of thread numbers of the process service ends in EAGAIN
  posix-lock-pages measure a full inode spread over 64 paid physical pages
  posix-lock-queue-core measure 64 genuine waits together with 64 held regions
  posix-lock-core measure public locks at the full inode64 limit
  posix-lock-lifecycle-rules verify the five L2-L6 lock lifecycle rules
  posix-procs [--repeat N] run the C probe of POSIX processes: posix_spawn from the
            boot image and from files through the process service
  posix-procs free         the `free` level of a record at its children of fork and spawn
                           and at its new images, and the break that passes none
  posix-procs clock-break  the probe whose process clock stands still: the check of the
                           work fails by its name
  posix-procs fork-stop-break
  posix-procs deferred-stop-break
                           the probe on a layer whose stop of a fork reads a thread
                           before it asks for the entry
  posix-procs fork-lock-break
                           the probe on a layer whose call on a file lock is no
                           section, under a fork
  posix-procs kept-break   the probe on a process service that keeps one handle of
                           each child: the pool check after the second crowd fails
  posix-jobs  check STOP/CONT wait reports, masks, directed signals and orphans
  loader-channels verify ordinary loader channel provenance and descriptor transfer
  process-steps [grid | branches [machine]] measure process service steps (2G by default);
            with grid, the heartbeats of the services on one grid, the worst phase of their wait for init
  wcet coverage [--jobs N] [--all] [--skip PROBE]... [--from DIR] [--out DIR]
            run the kernel probes under QEMU's trace plugin and list the
            blocks of the entry paths that none ran (docs/wcet.md); --all runs
            every guest probe, not the kernel group's only
  wcet bound check reviewed loops and compare estimates with kernel measurements
  wcet keys  build the icount kernel and refresh uniquely matched loop keys
  wcet stack [--limit BYTES]
            the deepest kernel stack of the entry paths against its size
            under -icount with a crowd of children
  relibc-threads-hvf the same on the host's processor (Hypervisor framework)
  busybox   run BusyBox cat from the boot image against ramfs in QEMU
  ash       run a BusyBox ash builtin script in QEMU
  ash-shell  run an interactive BusyBox ash in QEMU (Ctrl-A X quits; the end of
            the shell ends the machine and gives its status)
  dist       build the release files of this version in target/dist, signed with the development
            key (docs/release.md)
  image-variants [NAME...]  build the boot image of each variant a user or a release can choose
  aws-layered-check  build the image of the shell on EC2 and fail unless it holds layerd and an init with
            layered-root (unless STAFETO_LAYERED_ROOT=0 asks for the plain image); the release runs it
  release-build [--previous INDEX] [--no-abi]  the first half of a release in target/stafeto-release: the
            packages (carried from INDEX), both images, the kernel and the stage of tools/dist.py
            With --packages-only (--tag TAG | --trial) it carries and builds the packages of a
            published series and nothing else: a packages-only update (docs/release.md)
  release-check [--packages-only [--tag TAG | --trial]] [DIR]  refuse what the build job left that is not a
            file of a release (of an update)
  release-pack [--packages-only (--tag TAG | --trial)]  the archives of a release (the files of an update)
            in target/dist from target/stafeto-release after it is signed
  ramfs-room [break]
                  write a file of most of the free room, remove it and write the next at once
  ash-shell-exit  check that `exit 3` ends the machine and gives 3
  ash-dialog  check an interactive BusyBox ash dialog in QEMU
  libc-test [audit|--ramfs|--layered|--data]  run upstream libc-test executables against guest relibc
  busybox-tests [break|new|audit]  run upstream BusyBox tests under guest ash
  image base|full [run]
            build the base image (the base packages as layers) or the full
            image (all packages), and with `run` boot it in QEMU
  image-listing [--out DIR] [image...]
            build the images that hold packages and write the listing of the
            tree each shows (path, mode, owner, SHA-256), for comparing
            two builds
  kernel-size  build the shipping kernel and print its .text per source file,
            the boot-only part and the image size (docs/kernel-size.md)
  packages  check the package descriptions (packages/*.toml) and that every file
            of the shell image has one owner; with `table` builds the image and
            prints its packages with their sizes
  keys      the keys that sign packages: `keys root|release <name> [--dir D]`,
            `keys certify --root R.key --key K.pub`, `keys revoke --root R.key (--init | --key N --since T|start)`,
            `keys show <file>` (docs/packages.md)
  pkg-build [name...]  build the package files (.stpkg) in target/pkg; `--recipe` prints the inputs
            of the fingerprints instead; `--previous INDEX` carries the packages whose recipe did not
            change from a published index (docs/packages.md)
  repo      build the package files and a signed repository of them in target/repo
            --repository NAME sets the signed index name (default stafeto)
            (`--check` checks one; `--no-sources` skips the source archives; `--dir D` puts it
            in another directory, which must be empty or new, or under target/; `--previous INDEX`
            carries; `--from DIR [--storage | --relative]` writes the index of the files of DIR without a
            build (`--relative` names every file by its path in DIR); `repo demo` makes a one-package
            repository for the dry run of tools/sign/stafeto-sign; `--check --official` checks with the roots of keys/; `--check --with-official` trusts
            the development root and those roots)
  pkg-identity  check that the flat images and the packages give the same bytes at the same
            paths, that the repository is whole and that a package builds again to the same bytes
  dist-licenses  check that the release archives carry the notices of the packages they
            hold and no others (no notice of F-Stack in the archives without it)
  pkg-sign  sign again with the release key the packages of a directory that the development key
            signed (only the last page changes; `--key K.key --cert K.cert --dir D`)
  image-repack IMAGE --packages D  put the package files of D into a boot image of the same layout
  abi       the fingerprint of the ABI of the packages against packages/abi.txt (`--check`, `--update`,
            `--freeze`, `--explain`; `--release` wants a frozen series; docs/packages.md)
  pkg-repro build every package twice from scratch and compare what they install (a runner: probe.yml)
  pkg-ci [index]
            pkg-build, repo, abi, pkg-identity and dist-licenses in a row (the job `pkg` of CI);
            `index` leaves out dist-licenses, which has a share of its own on GitHub
  init-reserve  build the programs of the base table that restart and check that the largest
            need of a restart, DMA objects included, fits INIT_RESERVE_PAGES
  netd-quota  build the network service and check that the quota of its records
            covers the tables of its mappings and its kernel objects
  htop-dialog  check htop in an ash dialog in QEMU: processes, CPU and memory meters, quit
  cpus-dialog [N]  check the CPUs in an ash dialog on N CPUs (4 by default): nproc, /proc/stat,
            the spread of loops over the CPUs, taskset, htop
  script-exec [breaks]  start scripts on RAM and layered roots from ash and bash (#1131, #1147); with breaks: ignore the RAM interpreter line and check a script that faults
  proc-budgets [breaks]  read /proc/budgets in an ash dialog in QEMU while a budget overruns for 80 s; with breaks: init writes no total, the process service may write the page
  ncdu-dialog  check ncdu in an ash dialog in QEMU: directory sizes, hard links counted once, quit
  nano-dialog  check GNU nano in an ash dialog in QEMU: typing, arrow keys, save, exit
  vi-dialog  check BusyBox vi on the data volume in an ash dialog in QEMU: type, :wq, cat, reboot of the same disk, cat
  doom-headless [MACHINE]  check Doom in the games image (boot-doom.img): from ash, without a
            screen, it plays the demo of Freedoom (-timedemo demo1 -nodraw) and ash prompts again
  doom-probe [MACHINE]  the goal: from ash, `doom -iwad /games/freedoom1.wad` shows the title screen (QEMU's
            screenshot has the CRC of the guest's frame), the keys of the menu lead to the first level, a
            turn changes the view, the menu leaves with code 0 and the prompt of ash; Ctrl-C leaves too
  doom-measure [MACHINE]  the numbers of Doom with the screen: frames a second of the demo, the memory of the
            process, and on a machine under emulation the longest steps of the display and input services
  doom [--machine hvf]  play by hand: QEMU with a window (cocoa on a Mac) and the console on the terminal;
            at the prompt type `doom -iwad /games/freedoom1.wad` (Ctrl-A X quits QEMU)
  bash-shell-exit  check that `exit 3` of bash (`exec bash`) ends the machine and gives 3
  bash-dialog  check an interactive GNU bash dialog in QEMU (bash started from ash)
  ls        run BusyBox ls against the RAM file service in QEMU
  layer-names  check that the layer's libraries export no C name
  coverage  compare POSIX.1-2024 XSH names with relibc and the POSIX startup archive
  os-test [--layered | --data] [--jobs N] run os-test's io, malloc, process, signal and basic spawn,
            exec and fork tests on relibc, a boot a suite with the tests started from
            files, N boots at a time;
            the table goes to target/measure/os-test.txt; fails when a
            test of tests/os-test/pass.txt does not pass; with
            --one NAME, one test in a boot of its own, with its log;
            a FAIL verdict from --one returns a nonzero exit status
            --full-basic runs the complete pinned basic corpus in bounded batches
  data-save a file saved the way sed -i saves it (temporary file, mode, fsync, rename) under /data and
            read back after a second boot on the same disk (the Open POSIX runner's image with the data
            file service); replaces the plan's vi scenario
  open-posix [--data | --layered] [--full | --files | --only PREFIX] [--jobs N] run the Open POSIX Test Suite (LTP 20260930)
            --files selects the data volume's file sections on any root
            on relibc in bounded batches, N boots at a time; without --full only
            the tests of tests/open-posix/pass.txt, which must all pass; --only
            runs the tests whose names start with PREFIX and shows their logs; the
            table goes to target/measure/open-posix.tsv; --data runs the file-related
            tests (fsync, aio_*, lio_listio, mmap, munmap) with their scratch files on
            the data volume (data file service, TMPDIR /data/tmp): the tests of
            tests/open-posix/data-pass.txt must pass, those of data-expected-not-pass.txt
            do not by design, any other failure is a defect; --layered runs the suite on the
            layered root (the layer service over a blank data volume, the files of the image
            as the lower set): the tests of tests/open-posix/layer-pass.txt must pass, those of
            layer-expected-not-pass.txt are the differences from the RAM root; with --full it
            also lists every difference from tests/open-posix/pass.txt
  os-test-headers compile and link the pinned include corpus and check namespace
  posix-tty run the C probe of the terminal: termios, isatty, ttyname and the
            names of terminals through the terminal service, with typed input
  posix-tty-control-steps measure full terminal control with sixteen live clients
  posix-tty-steps measure controlling terminal, last-slot groups and full walks
            under -icount; startup dependency waits are printed separately
  posix-tty-vz the same over the Virtio console on Apple VZ
  tty       check the terminal service in QEMU under -icount: line editing,
            echo, INTR, raw reads with VMIN 1, output that waits for the
            driver, and each step of the service under term B
  tty-vz    the same checks over the Virtio console on Apple VZ
  profile LOG --elf NAME=PATH|--image-dir DIR [--process SERIAL=NAME] [--console FILE] [--unnamed NAME] [--top N] the flat profile (function, samples, percent) of a capture of the sampler of the program counter (LOG is the pcp lines of a console or the record of the capture program)
  trace-timeline  QEMU deadline capture, Perfetto conversion and early-cut control
  trace-tail      QEMU paced request capture with a forced long switch pass
  wake-latency [--break] the wake-up latency program (aws bench --latency) on QEMU: two short phases, the records must read back with the counts adding up and the load running in the hostile phase only; with --break the measuring thread runs below the load and the check must fail
  pc-capture   the capture program of the profile (aws bench --profile) on QEMU: the record of the fold goes out on the console in the framing aws bench reads and must read back with the hot function on top
  pc-profile   the sampler of the program counter (kernel feature stamps-pc) on QEMU: a program spins in two functions, and the profile must put the hot one on top
  pc-breaks    the same probe and the host tests on a sampler with a wrong address, a fixed period and a catch-up burst: each must fail
  stamps-detail-probe  compare stamped holds and verify detail records in the EL0 tests
  detail-breaks  check the seven deliberate detail failures
  pc-identity [BASE] compare normal, ktest, stamps, stamps-pc, init and process service executable sections with BASE (default origin/main)
  pc-identity-break a kernel with a deliberate difference in code is told apart from the plain one
  console-flood the watchdog of the console driver under a spinner at level 31 on its CPU and a 60 s flood: init never marks the driver suspect or silent, every line that came is whole and in order
  console-lines six writers print lines of four lengths at once, one stopping after its first piece: each line comes to the console once and whole
  entropy [--hvf] run the probe of the entropy device's driver in QEMU
            under -icount: fills, a restart of the driver, its longest
            steps; with --hvf under HVF on Apple's GICv3 and QEMU's GICv2
  entropy-vz run the probe of the entropy device's driver on Apple VZ
  pci-walk [--hvf]      walk bus 0 on QEMU with the disk (virtio-blk-pci)
  pci-walk-vz [--net N] walk bus 0 on Apple VZ with N network devices (0 to 2)
            and check the console, the entropy device and the network functions
  blk-probe [--hvf|--plain] run the probe of the disk service in QEMU: refusals, a
            pattern written and flushed, CANCEL, the same file read after a
            new start of QEMU and a restart of the service, the errors the
            host injects, and the service's steps under -icount; with --hvf
            under HVF, with --plain on QEMU's emulation without -icount
  data-probe the data file service in QEMU: a table with store and data, littlefs formatted, a series of synced file operations, the same tree after a new start of QEMU
  data-crash [N] kill the data file service's machine in 12 places of its series of writes (or after sector N) and start it again on the same disk: every synced step is there and no file is torn
  sd-probe      the disk service over a partition of an SD card (services/sd-blk) on QEMU: the block probe, a restart under writes, a card taken out, refused cards, the data volume; `sd-breaks` its deliberate breaks
  data-probe fill the measurements of the data file service on a volume of 1 GiB with small and large files made offline (the layout of an older release): the boot that converts it, then the boot that reports the mount time, the first call, the listing of 1,000 entries, RMDIR, the longest WRITE, the removals and the refresh walk, the longest job of each method and the CPU of the worker in a walk; `data-probe lease` a hostile call beside an honest one on a file, `data-probe lease break` the same with the service's forward rule of a lease off, which the probe must catch, `data-probe lease turns break` the same with no turns between a lease's holder and the other jobs; `data-probe reconnect` crashes of the disk service that the data service follows, `data-probe reconnect breaks` its breaks; `data-probe fill breaks` the break `break-datafs-statfs-walks` fails its gate of the reads of a step
  store-probe [steps] run the package service in QEMU: a store written on the host is
            attached from the disk, the packages that fail their checks are skipped,
            a disk of zeros is formatted, the full scenario of installations, refusals,
            changes and removals runs on a disk of zeros and again after a restart;
            steps: the service's steps under -icount
            doom [--hvf]: Doom (freedoom and doomgeneric from target/pkg) installed on
            a disk of zeros and found after a restart, the start time of the service,
            on QEMU's emulation or under HVF
  store-crash [N] kill the package service's machine at each crash point of the
            note (or at point N), start it again on the same disk file and compare
            the store it finds with the state before or after the change
  init-wait run the wait of a record for the package service's READY: it starts after
            READY, after the deadline of 3 s, and at once when the service ended
  pkg-slot [breaks] run the C probe of the package service's session in fork, spawn and exec,
            a set-ID program (also while a user has filled the table of sessions) and the
            superuser's right, in QEMU; with the argument breaks: the same against the package
            service built without the places kept for the root, which it must catch
  pkg-probe [install|memory] [--hvf] run the package tool in the base image against mirrors of
            the repositories over https that the command starts and ends: pkg install doom
            and the demo, update, list, info, search, check and the log of the mirror
            (install stops there); the plain command goes on with every refusal, remove,
            upgrade, the second repository and a restart on the same disk; memory runs the
            install steps on EC2's store, the memory disk of 256 MiB on a 2 GiB machine with
            no disk, then removes Doom, installs it again and shows an empty store after a reboot
  gpu-probe [--hvf] run the probe of the display service in QEMU: a pattern
            shown, the screen compared with QEMU's screenshot by CRC-32, one
            owner, the screen's return, a restart of the service, and its
            steps under -icount; with --hvf under HVF
  comp-probe [--hvf | breaks] run the probe of the composition service in QEMU: windows of a client, a
            rectangle posted alone, two windows, the screen after a process ended and a window
            of the first revision, each compared with QEMU's screenshot by CRC-32, and the steps
            of the compositor and the display driver under -icount; with --hvf under HVF;
            with breaks, the compositor with each deliberate break of the windows'
            mappings, which must be caught
  comp-late-probe run the probe of the composition service with the screen opened late, from a
            request, by the steps of the work, under -icount: the longest step of the mapping
  focus-probe [--hvf | top] run the probe of focus and composition of two clients in QEMU: a window
            with an alpha over another, the screen after a click that raises one, after the
            manager's Super-Tab and after the second client ended, each compared with QEMU's
            screenshot by CRC-32, the keys of the window with the focus alone, a click of
            QEMU's tablet, then the window manager program with a native client and one of
            the first revision (the chord, the keys, the manager's end), and the steps of
            the services under -icount, and the top-window image (a frame linked to a
            window, a move, a new size, a close); with --hvf under HVF, with top only the
            top-window runs
  lvgl-probe [--hvf] run the probe of the LVGL demo in QEMU: the demo's first frame and the frame after
            the scenario of 22 injected events, each compared three ways: the CRC-32 the demo prints,
            the CRC-32 of QEMU's screenshot and the CRC-32 the reference program on the host
            (target/lvgl-host/lvgl-ref) draws; and the state line, the turns, the frames, the glyph
            evidence, the CRC of each band of 16 rows, the events taken by kind with none lost and
            the largest use of LVGL's pool; then, on QEMU's own emulation, the same under -icount with
            the longest steps of the compositor, the display driver and the tablet's driver
  desk [--machine hvf] run the window manager `desk` by hand: QEMU with the window of the screen (cocoa on a Mac), the keyboard and the tablet, and the console on the terminal; the panel's launchers start the programs of /etc/desk.conf (five windows of the probe's client), a window moves by its title, resizes by the corner of its frame (only `delta`, whose window holds the whole screen's buffers), maximizes, minimizes and closes by the buttons of its frame, Super and Tab switch windows, Super and Q ask the window to close, Super and Escape end the manager (it starts again)
  lvgl [--machine hvf] run the LVGL demo by hand: QEMU with the window of the screen (cocoa on a Mac)
            and the console on the terminal; at the prompt of ash type `lvgl-demo`, click its widgets
  frame-image build the images for the measurements of the frame time (boot-frame.img and
            boot-frame-steps.img: the screen, a disk and the network together with the loads) on
            the host and print their sizes
  frame-loads [steps] boot boot-frame.img (or, with steps, boot-frame-steps.img under -icount) and
            check that every load is alive: the paced client posts, the client of the first
            revision flushes, the CPU loop turns, files are written and the network loop makes
            rounds, each in its phases
  frame-probe [counters|trace] the frame time under the loads: boot-frame-steps.img under -icount, the eight
            phases judged against the bounds of the analysis (late, skipped, the time to
            compose, the steps of the services); with counters, boot-frame.img on QEMU's clock
            and the counts alone; with trace, the compositor also tells the bands by place
            and by ticks and what the long ones spent in the kernel and in the table of images
            (two more calls of the kernel in a band: the steps are not the gates' verdict)
  input-probe [--hvf] run the probe of the input service in QEMU: keys sent
            by the monitor reach the focus, the owner of the screen has it,
            and the service's steps under -icount; with --hvf under HVF
  vpn-boot-data [break|CASE]  the boot data of the VPN image from a fake metadata service (QEMU user network)
  net-census [break|counted-early]
                      netd walks its TCP connections when STATS is asked and not while idle. break:
                      netd walks them unasked. counted-early: a reply before any walk says counted
  net-wgd [ready|break|break-methods|break-join|break-key]
                      the VPN service with a user-space peer: handshake, UDP and ICMP exchange, kill,
                      generation 2 with a new key, the snapshot refuses writes (no root, no Docker)
  wgd-burst [break]   bursts of 48 frames through the tunnel under -icount on one CPU: the sending ring of wgd refuses at most 3 % of its frames. break: a ring of 64, which must refuse more
  wgd-idle [break]    the production loop of wgd idles for 120 s of guest time under -icount on one CPU:
                      the longest stretch of each piece of the loop, and no overrun of the data budget
  wgd-flood --phases g:u:r:ms,... [--echo N] [--sources N] [--shift S]
                      a flood of handshake initiations on wgd under -icount on one CPU, with an
                      honest peer beside it (rates per second of guest time)
  wgd-probe [restart] Linux WireGuard peer and a QEMU VPN guest on an isolated link
  net-probe zc-pad   delayed completions at TX wrap on one CPU
  net-probe [steps] [MACHINE] run the probe of the network service in QEMU on
            the user network (MACHINE is tcg or hvf): the address by DHCP and
            by file, 300 pings of the gateway, the registry of ports, the table
            of sockets filled to its limit with data on the loopback, a restart
            of the service, and its steps under -icount (TCG only); on hvf the
            rates of the loopback; with `steps` the measurement that chooses
            the frames of a step and the limit of the sockets (TCG only)
  net-vz [--net 2] [--static1] [--steps] [--fast] [--nginx] run the shell with the network service on
            Apple VZ: the lease, HTTP and the Mac's ping of the guest; with
            --net 2 the second device too (--static1: its static address);
            with --fast `fast-echo` claims the second device and the Mac
            reaches it: UDP echo, ping, ARP, kill -9 and a new claim; with
            --nginx (and --static1) `nginx-fast` serves the second address:
            the pages over HTTP and HTTPS, ping, kill -9 of the worker, the
            load of `wrk -c200`, the lazy start; every VZ
            run with a network claims a MAC suffix of its own (vz-run
            --mac-suffix), so guests side by side get different leases
  net-curl [steps] [MACHINE] run the sockets of the network service from the
            host: `httpd` of the guest answers 20 requests in a row and 8 at
            once through a forwarded port, UDP goes both ways, `net-sock` runs
            its checks in the guest, a new `httpd` takes the same port; with
            `steps` the service counts its steps with real traffic (TCG only)
  otel-live [breaks] run the live OpenTelemetry export (`traced`, #952) on QEMU:
            the collector on the host gets nothing without /etc/otel.conf or
            with a wrong line, then the spans of the IPC calls of the guest
            with their serves as children, after a 503 twice; `breaks` runs
            three images with a deliberate fault of `traced`, each must fail
  debug-probe [refusals|session|ends|lldb|start|hold]
            attach the host's gdb (STAFETO_GDB, gdb-multiarch, aarch64-elf-gdb, gdb) over SSH to a
            running program: the refusals, stack, breakpoint, steps, interrupt,
            detach; with `hold`, keep the guest for a session by hand
  debug-image [--key FILE]  build the debug image (boot-debug.img), SSH for the public key in FILE
  debug-run [--key FILE] [--ssh PORT] [--serial PORT]
            boot the debug image in QEMU: SSH on PORT (2222), the console here
            or on a TCP port as a serial line
  pi5 --debug [--key FILE] [--limit SECONDS] [--out DIR]
            the files of the boot partition of a Raspberry Pi 5 with the debugger
  debug HOST PID | -- COMMAND... | --serial DEVICE  gdb or lldb on a program of a running guest (docs/debugging.md)
  debug-serial      gdb on the serial line of the console with `gdbstub --serial`, among lines of
            the log: a session by value, Ctrl-C and SIGTERM, the idle limit
  debug-rule-breaks  the breaks of the rules of who may debug whom fail their host tests
  net-ssh [MACHINE] run the SSH server (Dropbear) of boot-ssh-probe.img: logins
            with a key from the host's `ssh`, a key and long passwords refused,
            the server's command line from /proc, the pseudo terminals
  users     run the ordinary account and the account tools on boot-ssh-probe.img:
            set-user-ID su, passwd and doas, adduser, chpasswd, deluser
  fstack-probe [write-blocking] [MACHINE] run `fstack-probe` in the guest:
            the TCP/IP stack of FreeBSD 15 (F-Stack) in a process on its own
            loopback: 16 MiB through a pair of sockets, kqueue, a partial
            write, 1 000 connections, a refused connect and the timer of a
            SYN sent again; with `write-blocking`, what one write of 1 MiB
            does on a blocking socket
  fstack-probe device [steps] [MACHINE] the stack of F-Stack on the second
            network device (QEMU, two devices): the claim, the echo of UDP and
            a page of TCP from the host through forwarded ports, the frames to
            the network service through the bypass ring, the copies below the
            threshold of free buffers; with `steps` the service counts its
            steps (TCG only)
  fast-probe [steps] [MACHINE] the second network device in the hands of
            `fast-echo` (QEMU, two devices): the claim, the lease again
            through the bypass ring, the echo of UDP from the host, EPERM for
            another user, EBUSY for a second owner, the device back after
            kill -9, a pause of 2 s before an echo; with `steps` the service
            counts its steps (TCG only); with `crash` the service ends while
            the program owns the device; with `break-look` the owner waits
            without a second look at its queue and the probe must say so; with `layer` `fast-layer` makes plain
            sockets and epoll over the stack in the process: the calls, the
            refusals, the echo and a page of 1 MiB, the wake of the idle loop;
            with `nginx` [crash|steps] `nginx-fast` serves the pages over HTTP
            and HTTPS from the stack in its process: 200 requests, the wake, a
            reload under load, a worker killed, the quit under a download, the
            worker under nobody
  nginx-probe burst [break]     check 64 guest connections to two nginx workers
  nginx-probe [steps] [MACHINE] run nginx in the guest from ash (boot-nginx-probe.img):
            a master and four workers under nobody with SO_REUSEPORT, 200 requests
            over 16 connections that stay open, 256 KiB answers by digest through
            the shared buffer, a reload by SIGHUP under requests, SIGQUIT, the
            variant with EPOLLEXCLUSIVE; no [alert], [emerg] or [crit] line; with
            `steps` the network service counts its steps (TCG only)
  nginx-probe cache [break] [MACHINE] nginx serves a page of 4,188 bytes from the data volume
            (boot-nginx-cache.img, 600 us a read of the disk): fewer than 0.01 reads of the
            disk for a request once the cache of file data blocks of the data file service is
            warm; with `break` the service never uses it and must show 2 or more
  nginx-bench [--machine hvf|vz|host] [--cpus N] [--no-buffers] [--quick]
            measure nginx on stafeto from the Mac (by hand: HVF through the
            forwarded port, VZ directly): the ceiling by wrk, latencies at
            10 to 90 % of it by vegeta, 1k and 256k answers, no keep-alive,
            one listening socket, the guest's reads of the files; `host`
            runs the load against Homebrew's nginx; table and raw output in
            target/nginx-bench/
  net-bench run [options] | tables DIR
            measure HTTP on stafeto (S4) against Linux (L1, L4) on Apple VZ
            with four CPUs each (stage P7; by hand, on a Mac that is not
            quiet): the limit of the NAT, a walk up a grid of rates with
            bisection to find R* (p99 within 1 ms, corrected for the lag of
            the load generator), confirmation and 50 and 80 % runs in
            rounds that alternate the systems, the floor of the Mac, the CPUs
            of the guest; one file per step in target/net-bench/<time>/,
            `--resume DIR` repeats nothing done; see docs/net-bench.md
  net-trace run [net-bench run options] | show [--worst N] FILE|DIR...
            perfetto FILE|DIR... -o OUT.pftrace writes a host timeline
            tail FILE.tl [-o OUT.pftrace] [--worker ID] [--datafs ID] ranks server-side requests
            otlp FILE|DIR... -o OUT.bin writes a local replay of service and program spans
            where the time of a request goes: `run` is `net-bench run --trace` (needs
            STAFETO_TRACE=1 for the build of the images with the time stamps along the packet
            path, lib/trace) and the table of each path's segments (median, p90, p99, share
            of the round trip) from the console logs; `show` reads logs already taken
  linux-guest build|run|check  the Linux guest of the measurement of the
            network (stage P7; Alpine 3.24 packages pinned in
            tools/linux-guest/alpine.lock, built on this Mac and never
            shipped): `build` makes target/linux-guest/, `run` boots it on
            Apple VZ with its shell on the terminal, `check` boots it and
            stafeto's image of the measurement (four CPUs, 1 GiB each) and
            compares the versions of nginx and OpenSSL, the fingerprint of
            `nginx -T` and the SHA-256 of /www, and fetches every file
  event-suites         run the libuv and mio pass lists on the network image
  rust-overflow        check std stack overflow diagnostics on main and worker threads
  start-stack          check the direct call paths of spawn, exec and fork
  posix-net instances  run one worker on each CPU of two, homed on the instance of its CPU
  posix-net boundaries        check ABI limits on the host and in the guest
  posix-net [steps] [MACHINE] run `posix-net` in the guest: the limit of 1 024
            descriptors, 1 000 sockets, a fork and an exec with many
            descriptors, epoll, poll and select over many descriptors; with
            `steps` the service counts its steps (TCG only)
  net-cwrelay [MACHINE] boot the shell with the CloudWatch reporter `cwrelay` and the fakes of the
            metadata service and of the three endpoints (tools/cwrelay_fake.py): off with no
            opt-in block; on with it, the logs, metrics and spans arrive signed, no secret leaves
            the process, a dead endpoint opens the circuit with no growth of memory
  net-ec2-key [MACHINE] boot the shell with the boot script of EC2 (`/etc/rc`, `/etc/rc.d/ec2-key`)
            against a fake of the instance metadata service on the host: the
            key file and its modes, the request without a token (401), no key,
            and a refused token
  disk-delay [data|root]  check nginx rates and layered boot on a 600 us disk
  net-try sendfile: with STAFETO_FAST_SENDFILE=1, check file generations and TCP reset on QEMU
  net-try layered-pkg: the package cases alone (`pkg upgrade` over a file of /etc copied up into the layer of the user, with the write guard on); the job `net-try` of ci runs them with the persist cases of both images
  net-try beside [break]: ten logins with a listing of /proc and /etc/passwd beside a busy shell loop on the layered image on one CPU, each within 20 s; `break` builds the layer service that lends nothing for the orders it posts and wants a late login
  net-try walk: the first login on a data volume that is walked after a stop that was not clean and has no home of `user` (or one the key cannot be read through), and the break of the wait
  net-try [MACHINE] boot the closest image on QEMU to the try-out on EC2 (boot-aws-qemu.img: the
            services of the AWS table over virtio-net): the page on 80, 443 and 8080, a login
            with a probe key, `pkg update` and `pkg search`, and the image check (no host key
            or private key in the image, every account locked, only the ports 22, 80, 443 and
            8080 answer)
  net-wget [steps|internet] [MACHINE] run `wget` of the guest against HTTP and
            HTTPS servers of the host, the lookups of the resolver against
            name servers in the guest (`net-dns checks`), and check the
            `/etc/resolv.conf` the network service writes; with `steps` the
            service counts its steps under that traffic (TCG only); with
            `internet` (by hand) the guest fetches example.com
  net [--machine hvf|vz] [--net N] run the shell with the network service on
            the terminal; ports 8080 and 2222 of the host are forwarded to
            80 and 22; with --machine vz it runs on Apple VZ with N network
            devices on the NAT and the Mac reaches the guest at its lease;
            `curl -s http://127.0.0.1:8080/index.html | shasum` after
            `httpd -f -p 80 -h /www &` fetches the page of the image
  efi [EFI|EFI_EL2] boot the system through the EFI loader under edk2 from a GPT disk with an ESP and compare
            the kernel's boot report with the same machine started with -kernel
  netd-demand [short | break | hvf ceiling|half|flood [--off] [--seconds N] [--rate N] | show FILE]  the sliding maximum of the network switch's demand (issue 1259; a measurement, gates nothing but its own drops): the image of fast-probe switch with netd built with `demand-record` (off in every release image), nginx-fast as the consumer and a load from the host; every activation of the switch thread goes to a ring, `posix-net stat` opens and ends the window and dumps it, and the host makes the sliding windows of 1 and 2 ms; `short` is one CPU under -icount, `break` a ring too short, which must be refused, `hvf` the loads on Apple Silicon (`--off` runs the same load on an image with no record, for the cost)
  switch-response [one [RUNS] | one-stream [RUNS] | one-flood [RUNS] | two [RUNS] | break [MODE] | show FILE | all]  the response of the network switch's periodic thread (measurement M1 of issue 752; it reports and gates nothing, and stands in no list of ci): the image of the try-out on QEMU with the network service built with `switch-response`, a consumer of the switch and a stream of datagrams from the host, and phases of 20 s of the guest's clock (quiet, programs at level 31 on the RAM files, the pipes and the terminal unpaced, the same paced at 100 us, quiet again): for each phase the histograms of the periods and of the steps, the longest, the late ones; `one` is one CPU under -icount with no stream (three runs), `one-stream` the same with the stream, `two` two CPUs under MTTCG (two runs, the last phase is the control), `break` puts the switch below the stack and fails unless the probe sees it slower, `show` makes the tables of a console log
  layer-cli [breaks] the command layer in the shell of the image of the try-out on QEMU, over two boots of one blank layered volume: a script runs status, freeze, list, check, rollback, squash and remove (the lines and exit codes are checked), a prefix of a chain id, freeze as user 1000 (exit 1 and the line of the superuser) and bad command lines; between the boots the host changes one byte of a file of the layer the squash made, and boot 2 must exit 1 from `layer check all` with the name of the file and show the layer damaged; with the argument breaks: the command that exits 0 after a difference, which the probe must catch
  layer-load sealed [FEATURE]
             measure on one CPU how long a client waits for the seal of a layer while twelve
             programs write (#1253)
  layer-load boot the image of the try-out with the layered root on QEMU with 2 CPUs under MTTCG (no -icount) and run two phases of freezes and a restart of the layer service, one on a quiet machine and one beside two busy loops of the shell: no silent service, each freeze ends within 120 s, and the time to the new instance, the wait of the build for a call, the wake of the worker of the data file service, and the wait of a program for a copy up and of a FREEZE for its commit stay within a ratio of the quiet phase (the changes of the level of the worker per second and the cost of one change are told); with the argument breaks [FEATURE]: the data file service whose worker stays at the level of the programs, the layer service whose hasher stays below them and the one whose worker stays at 29 with no `rt::lend`, which the probe must fail
  layer-time [loops N] build the image of the try-out with the layered root and the measurement (the program layer-time), boot it on QEMU's EFI machine with the volume of the steps probe (8,192 names) and print the measurement: the build of the index, the first path of a fresh process, the copy up of lower files of 1 KiB, 1 MiB and 16 MiB and of an open that truncates, then the steps of C5 (freezes with and without load, a rollback, a check of all layers, a restart of the layer service); the local twin of `aws image --layered` and `aws boot --end layer-time: c5 done`
  efi-time  boot an image with the clock service through the loader under edk2 and check that the loader writes the
            firmware's time into boot-time and the clock service starts there (within 120 s of the host)
  efi-tpm   the probe build of the EFI loader (tpm-probe) under edk2 with swtpm on QEMU: the same fingerprint over two boots of one TPM state, another with a fresh state, no TPM, a TPM without a command, a TPM that answers with errors; every boot reaches the shell
  vpn-writes [break] the VPN image (`aws image --kind vpn`) on its twin under edk2 with swtpm and the root disk on NVMe, with no snapshot mode: over a boot, two handshakes with 2 MiB through the tunnel after each, a restart of wgd and the orderly stop of the system the root disk gets no command but reads and flushes, and none after the host saw the first line of the kernel (QEMU's block statistics and the trace of the controller, counted by the host), and the file is the same. break: the loader reads sector 0 and writes it back, and the count must catch it
  efi-identity [loader|vpn|break-key] the loader of the VPN image (vpn-identity) under edk2 with swtpm: the same public key over two boots of one TPM state, another with a fresh state, the TPM's random bytes in the boot seed, no TPM, a TPM without HMAC, no RNG and a TPM without GetRandom (no identity); the kernel hands the seed to init's page and clears the tree (loader). With the VPN image (vpn): the key of the TPM reaches wgd, a handshake with a peer completes, the same public key over a restart of wgd and over a second boot, identity boot, a failed TPM with and without identity boot. break-key: init gives a restarted wgd a fresh key, which the probe catches
  reboot [break]  reboot and poweroff of BusyBox: nobody is refused, root's reboot restarts the machine
             and poweroff stops it; break: a service that lets any user stop is caught
  efi-vz    boot the disk of the EFI loader on Apple VZ (VZEFIBootLoader) to the shell
  efi-fixtures take the firmware's tables and memory map and QEMU's own tree as the samples of the host test of firmware-tree
  safe-mode [console|break]  the safe mode and the console alone on the try-out image: the ladder under edk2 and
                        SSH; /run/stay-safe and the restart that ends the mode
  efi-ladder [break]  a system that resets at once climbs the ladder of the starts under edk2: the pauses, the modes,
             the count from one after a long enough break; break: the loader that writes no count is caught
  efi-breaks the deliberate breaks of the loader: each fails its host test and, where it can, its run under edk2
  posix-random run the C probe of getentropy, getrandom, fork and the set-ID sessions in QEMU
  posix-random-steps the same probe under -icount with the pipe service's steps counted: VerifySession against term B
  posix-random-net run the set-ID probe of the network session (forged channel replaced, inherited socket kept) in QEMU
  posix-random-net-two the same with two stack instances of the network service on two CPUs: a socket homed on the second instance survives
  posix-random-net-two-steps the same under -icount, the steps of both instances
  posix-random-net-steps the same under -icount with the network service's steps counted: VerifySession against the margin
  layer-posix run the C probe of the POSIX layer on the layered root (open, read, stat, readdir, chdir, openat, fork, spawn and exec of the descriptions of the layer service, the rights of another user, EROFS for writes to the lower set, the session in the slot of a set-ID program) over the layer service on a volume made offline, in QEMU; with the argument breaks: the probe built with each deliberate break of the layer (no path routed to the service, no session for a child, no session check in the loader), which it must catch; with the argument restart: the layer service and the data file service end between the commit of a change (mkdir, rmdir, an exclusive create) and its answer, and the change is EIO and made once, while a read goes on once with the next instance (with restart breaks: a change sent again after the end, which the probe must catch); with the argument ash: BusyBox's ash on the layered root (`ls -la /etc` and reads of names of the layers); with the argument script: a script that starts with `#!` in a layer of the user runs through its interpreter (exec and spawn, the interpreter checked as every program is; with script breaks: an interpreter not checked, which the probe must catch); with the argument boot: the write guard of the RAM file service is on after READY of the layer service, and a machine with no data volume has the root in memory with no guard (with boot breaks: the guard on from the start, which must fail the write); with the argument write: the changes of names on the layer (create, write, mkdir, unlink and rmdir of lower names as marks of deletion, an opaque directory, rename, symbolic links, the rights of another user, a sticky directory) and a second boot on the same disk that must see the same names; with write breaks: the same with each deliberate break of the layer service (no mark of deletion on the volume, no sticky check), which it must catch; with the argument copy: the copy up of a lower file on its first write (the number, owner, mode and times kept, an empty copy for `O_TRUNC`, a lower directory and a lower link, a program that is never copied, two writers and one copy, a signal during the wait of a copy of 16 MiB: EINTR without SA_RESTART, success with it) and a second boot on the same disk that sees the copies and finds `work/` empty; with copy breaks: the same with each deliberate break of the copy (numbers of the counter, no attributes, a program copied, a rename that leaves the old name unmarked), which it must catch; with copy race: names deleted and made during the copy of a rename, two renames of one file, fourteen files for the twelve places of the table of copies; with copy full: a copy of a file of 20 MiB on a volume of 16 MiB (ENOSPC for every waiter, the lower file whole, work/ empty on the next boot); with rollback [breaks]: three frozen layers and a live one, a rollback to the lowest and a rollback forward to the deferred layer that held the live names (every name back with its bytes), the removal of a deferred subtree and the squash of two layers, and a second boot on the same disk (the break that drops the live layer at a rollback and the one that moves a squash down into the lowest layer of its range must be caught)
  layer-reads the reads of the device the build of the layer index takes on the volume of the scale probe, in memory (the host cost of a build; the gate is 5,000)
  layer-steps run the steps of the layer service at the scale of its limits under -icount on one CPU (a volume of 8,192 names in the live layer: a chain of 246 directories with a file at its end, a path of 253 components, a merged listing of 1,024 names): the probe passes and no step of the service is over 0.9 B, while a lower file of 64 MiB is copied up meanwhile (the reads of the copy in the RAM file service are under the gate too); with the argument breaks [FEATURE]: the service that walks the whole layer in one step, the one that copies in its own step and the one that hashes the seal of a layer in its own step (or the one named), which the gate must fail
  layer-cut copy [N] the power cut during a copy up and between the steps of the rename of a lower file: the layer service built with the feature probe-cut stops at each of six points (the file in work/ made, its first cell written, the file whole and closed, the copy renamed into the layer, the old name of the rename marked, the volume with the new name) and the machine is killed on the line; the same disk is started again and a probe must find the copied file whole with the lower attributes, the renamed file under the old name or the new and never both and never torn, the cut rename done again, and work/ cleared at the start (held where the cut left a file in it); with the argument breaks: the layer service that makes the copy at its final name, which the probe after a cut in the middle of the copy must catch
  layer-cut seal [N] the power cut during the seal of a frozen layer: the layer service built with the feature probe-cut stops in the middle of the seal (point 7: the second file of the layer is hashed) and between the renames of the MANIFEST and INODES and the COMPOSITION that says the layer is sealed (point 8) and the machine is killed on the line; the same disk is started again and the layer must end sealed with the root the host computed with code of its own for the same files, and work/ must be empty
  layer-cut freeze|rollback|squash|remove [N] the power cut during an operation on the layers: the layer service built with the feature probe-cut stops at a point of the write of COMPOSITION (written and synced, renamed), of the list of a squash, of its moves or of the removal of the files of a layer, and the machine is killed on the line; the same disk is started again and the names must be one of the two views whole (before the operation or after it), the operation must end by itself, and no line of COMPOSITION may say squash or removing and work/ must be empty
  layer-tamper [breaks] the check and the start from the MANIFEST of a sealed layer, on a disk the host changes between three boots: one byte of a file of the second layer (the check names the file, LIST shows the layer damaged, the root stays) and one byte of its MANIFEST (the start raises the root, STATUS says degraded, the names of that layer are gone and the layer below reads the same); with the argument breaks: the service whose check skips the sums, which the probe must catch
  layer-restart run the probe of the restarts of the layer service and the data file service (the layer service ends on an OPEN of /.die and after the data file service ended, both come back: the old session is dead, a description of the old instance answers STALE, a file the data file service holds is read on, a new session lists and reads as before); with the argument breaks: the layer service whose instances all carry one epoch, which the probe must fail
  layer-names-probe run the probe of the names of the layered root (a POSIX program of the root that speaks to the layer service directly: TakeRoot, SESSION, redirects of lower names, the pass of a file of the layer and its bytes, merged listings, marks of deletion, an opaque directory, the numbers of stat, EACCES for another user and EROFS) over a volume made offline, in QEMU; with the argument breaks: the same against the layer service built with each deliberate break, which it must catch; with the argument steps: under -icount on one CPU with the steps of the service told
  data-posix run the C probe of the reading paths of /data in the POSIX layer (open, read, stat, readdir, chdir, fork, spawn and exec, permissions) over the data file service on a volume made offline, in QEMU; with an argument: write, cap, full, restart, throughput, fast (64 MiB through the window against the bounds of the plan, judged by counts of disk operations, flushes and jobs), fast-break (the fast probe on a service that flushes the disk after every 16th write, which the counts must catch), atomic (atomicity, lease, signals, fork, restart of the large calls), steps (the service's steps and the CPU time of its parts under -icount, on one CPU and on two), atomic-break FEATURE (the atomic probe on a service with a deliberate break, which it must catch), absent-break (the read probe on a process service that answers UNREGISTERED where it should say ABSENT: the first path of the root waits for a layer service the image does not have, which the probe must catch)
  posix-display run the C probe of the display service's session in fork, spawn and exec, and of the display piece of the map, in QEMU
  wfc-probe run the scene demo on OpenWF Composition (<WF/wfc.h>) in QEMU with the compositor: two scenes of three elements (a stretch, quarter turns, a flip, the filters none and faster, a global alpha and a mask) over the windows of two producers, and a third scene of the window of the first revision shown straight, committed in turn 100 times and each composed on request, QEMU's screenshot compared with the CRC of the host's reference (tools/wfc-ref), then the scene changed 100 times on an active context with every screenshot one of the two and both of them among the shots; then scene D (the bilinear filter: two stretches, a flip, a quarter turn) committed once, its screenshot compared and its frame time printed; the counters of the service (no frame failed, bands grow, scene C a frame shown straight) and the device's trace; then the steps of the compositor and the driver under -icount
  wfd-probe run the display demo on OpenWF Display (<WF/wfd.h>) in QEMU with the display driver alone: 100 frames bound to the primary pipeline in turn, each compared with the guest's CRC, the host's own and QEMU's screenshot, and the cursor moved 100 times (the device's trace); then the driver's steps under -icount
  window-so  run the C probe of the window library in a dynamic program on libc.so in QEMU: a window, a post, the bit that frees a buffer, the screen description; with the argument breaks: libc.so without the names of the window library, which the probe must catch
  posix-window run the C probe of the window library (<stafeto/window.h>) in QEMU: a window with two buffers, the bits that free them, events, fork, a signal and close, the frames compared with QEMU's screenshot
  desk-probe --api run the C probe of the manager's calls (<stafeto/manager.h>) in QEMU over the compositor with a keyboard (transport 15) and a tablet (transport 6): the manager subscribes, sees a client's window and gives it the focus, reads its title by INFO, frames it with a window of its own tied by LINK, moves the pair, resizes the client by CONFIGURE and hears RESIZED, hides and shows the pair, asks the client to close; the child of the manager is refused with EPERM; a key and a tablet click sent from QEMU reach the window with the focus
  desk-probe run the window manager `desk` in QEMU over the compositor with a keyboard and a tablet: it starts three clients and frames them, and the probe does what a person does with the pointer and the keys of QEMU (a click on a title, a drag of a title, Super and Tab, Super, Shift and Tab, a click on a cell of the panel, the close button, Super and Q on a client that ignores the request and gets SIGTERM after 5 s, Super and Escape and the record's restart) and waits after each action for the list of windows it must make; the same run under -icount judges the compositor's steps
  display-probe run the C probe of the screen and the keys of libc.so in QEMU: stafeto_display_open, _flush, _close and stafeto_input_read, the screen compared with QEMU's screenshot, keys sent by the monitor, fork, exec, a restart of the display service
  layer-probe [steps] attach and detach layers of the RAM file service in QEMU; steps
            measures the steps of the layer calls under -icount
  posix-fdx [--part P | --break NAME] run the C probe of the descriptor calls Wayland needs (SO_PEERCRED, descriptors in flight, later flock, eventfd, memfd, timerfd, signalfd) in QEMU and set its lines against Linux's: on a Linux host the same C files are built and run there and must print tests/posix-fdx/linux.txt; elsewhere `linux: skipped`; the departures are in tests/posix-fdx/departures.txt
  wl-pair [breaks | stress] run the pair probe of libwayland in QEMU (tests/wl-pair): a libwayland server on relibc starts its client with posix_spawn, checks the pixels of shared pools (memfd, then files of the runtime directory), grows a pool with mremap, reads SO_PEERCRED and takes SIGCHLD and its own SIGTERM through the signalfd of its loop; both modes must print `ticks 50 checked N matched N` (N at least 5), `peer pid matches child: yes`, `child exit 0` and exit with 0; `breaks` runs the three deliberate breaks (no SO_PEERCRED, mremap answering ENOSYS, F_GET_SEALS of a file not failing); `stress` runs a hub and seven clients of its root that send descriptions nobody reads, and the list of 16 messages, the ring, the share of a root and the descriptions of a session must answer with their errno (the lines of the pipe service's counters are printed in each run)
  posix-fdx-steps run that probe under -icount with the pipe service's steps told, against term B
  posix-fdx-breaks run that probe built with each deliberate break of the memfd and signalfd rows (nine: the features break-memfd-*, break-eventfd-* and break-signalfd-*, also `posix-fdx --break NAME`); the rows each break is made for must print another outcome
  posix-sock run the C probe of sockets in QEMU
  posix-sock-steps measure the steps of the socket calls under -icount, against term B
  posix-ipc run the C probe of message queues, semaphores and shared memory in QEMU
  posix-ipc-break-sem-lock the probe with relibc's lookup of a named semaphore under a lock, from a local clone: its handler row must fail
  posix-ipc-break-fork-ended the probe with a fork that copies the stacks of ended threads: its row of a child's threads must fail
  posix-ipc-steps measure the steps of those calls under -icount, against term B
  nvme-breaks the deliberate breaks of lib/nvme fail its host tests
  data-image <path> [--size 2G] [--fill] the data volume of the image of EC2 made offline: a sparse file with the table and an empty file system, made by the code of the first boot of datafs
  datafs-breaks [FEATURE...] the deliberate breaks of lib/datafs fail its host tests (all, or the ones named)
  nvme-persist [breaks|lba4096|mdts1|steps|upgrade|key [nodisk|wrongdisk [breaks]|foreign|image [grown]]|blk-probe|shutdown|stop-handlers [breaks]] the package service on an NVMe disk under QEMU with edk2: the store probe, QEMU killed, the machine again on the same disk file; breaks: the service that writes one sector off must be caught; upgrade: a data volume made as the 0.5.1 image leaves it (no attribute on any entry, the key under /ssh) converted at the first mount of this tree, the modes root 0755, /ssh 0700, key 0600 and the key fingerprint the same on two boots; key: the host key service on the NVMe data volume, the same key fingerprint on two boots of one volume; key nodisk: no data controller, the shell comes up and the key is new on each boot; key foreign: the serial the record wants over a file shaped like a fresh volume of EC2 (the first and last 4 KiB zero, bytes between), datafs says where the first non-zero byte is, prints no byte of the disk and leaves it alone, the key is new on each boot; key image [grown]: the data image of the AMI (`data-image`) as the data disk, mounted on the first boot with no formatting, the key saved and restored (grown: the file 1 GiB longer, the backup of the table moves to the end first); key wrongdisk [blank]: a controller with another serial number is left alone and its file keeps its SHA-256 (breaks: the check of the identity always passes and the case must fail); blk-probe: the probe of the disk service over NVMe with a restart of the service; shutdown: init stops the system (SHUTDOWN) with the NVMe controller stopped and the machine off; stop-handlers [breaks]: the same with two POSIX programs and a file on /data, the stop handlers of the process service and datafs, and the file read back whole on the next boot
  ena-breaks  the deliberate breaks of lib/pci, lib/ena and the places of init's table fail their host tests
  entropy-seed run the entropy service on QEMU with no driver, from the boot seed alone: keys at once, a key again after the service is crashed and restarted; the service that ignores the page must be caught
  random-breaks run the probe of getentropy in C with a loader that gives AT_RANDOM as zeros: the probe must fail
  posix-random-rejoin-steps measure the steps of EntropyRejoin in the process service under -icount, against term B
  random-restart-breaks run the probe of the restart of the entropy service with a loader that keeps a closed session, a layer that never reconnects, and both, and the probe of EntropyRejoin with a layer that never asks, a process service with no check of a second session, of the instance a process was born under, or of the limit: each must fail
  posix-random-restart end the entropy service while programs start, on one CPU and on four: every program has AT_RANDOM and getentropy; programs with no channel to init get new sessions through the process service
  console-strip-break the init tests on a kernel whose port shows the headers of the pieces of long lines: the check of the wire must fail
  smp-stacks on four CPUs: CPU 1 overflows its stack into its guard page, the
            kernel leaves out a CPU whose stack finds no memory, and the kernel
            tests with the guard page mapped fail the test of the stacks
  fp-switch-break  run the kernel tests with no save and load of the FP
                   registers in the measurement of the FP switch: its test fails
  reclaim-break    run the kernel tests with no limit on the address spaces a
                   section of the reclaim frees; the test of that must fail
  cmd-queue-break  run the kernel tests with a reader of the queue of commands
            that steps over a position not yet filled: the test of the order must fail
  seed-breaks run the kernel tests with the boot seed left in the device tree: the test of the wipe must fail, and only it; then the identity seed left there, and the device tree copied for init before the seeds left it
  pi5-ssh    the image of the Raspberry Pi 5 release on QEMU: the public key of the command line opens the account user over SSH and one server runs after the shell came back three times; with no key or a damaged one the port stays closed; a launcher that runs the boot script in each instance must be caught
  device-tree the Ethernet address of an alias of the device tree reaches a program under QEMU: from local-mac-address, from mac-address, none without the alias and none for a tree above 1 MiB
  its-drop  boot the kernel whose self-test events cannot arrive: MSI must go off with a line and the boot go on; the break that ignores the result must be caught, and LPIs taken 200 ms late must leave MSI on
  its-lpis  boot with EnableLPIs and tables of the firmware preset on every redistributor: the kernel clears the bit and its LPIs arrive; the break that keeps the bit must be caught
  its-int   boot the self-test of the ITS in QEMU on four CPUs: an event mapped to each CPU's collection, raised by INT, received there; with the break (every event on CPU 0) the run must report the failure
  its-mapped  the kernel tests with a check of the mapping that reads GITS_CREADR on every call, and with one that takes the commands sent for commands run: each fails its own test
  lpi-gate  the kernel tests with the floods of LPIs on four CPUs, then each break of the limit on the rate of LPIs: each fails its own test or the boot check of the priority mask
  watchdog [breaks]  the kernel's watchdog over init on QEMU: a hung init and a panic after the arming reset, INIT_END_OFF and a panic before it power off, stafeto.watchdog=off; with breaks each planted break fails its check
  llq-kernel  the kernel tests with the breaks of the write-combined device window and of the pin of memory to a device: each fails its own test
  debug-breaks [part]
                the kernel tests with each break of the debug session (rights, the wait of STOP, the gate, PASS, ONLY, the CPUs asked): each fails its own test
  map-hold  the kernel tests with the breaks of the hold of OBJ in mem_map (the buffers of many threads looked at in the section of the entry, no second look at the buffers, 16 pages of a lazy object a portion): the first two fail a test of the sections of the call, the third pushes the longest hold past OBJ_HOLD_MAX
  quota-refund  the kernel tests with the breaks of the late refund of a dead process (no refund, a second one): each fails its test
  suspend-continuation  the kernel tests with a suspension that forgets the reference of a continuation whose portion runs: the kernel stops at its own check
  shell-level  the kernel tests with the shell of an ended process queued at the level of its last reference alone: the test of that level fails
  lazy-kernel  the kernel tests with the breaks of the lazy memory object (rights, a mapping into another process, a touch with no access, and on two CPUs a page that keeps the bytes of its frame, a second charge for a page, a wrong page after a cut, a writable page in a protected range, the races of one page: a touch that maps a mapped page again, an unmap that leaves descriptors, a failed table that gives the charge back): each fails its own test
  its-slow  the kernel tests under -icount with an ITS that seems slow: every bound holds (B_4 under 32 000), and with the teardown that waits in one portion or a wait that ignores a pending interrupt a test fails
  budget-hog [--cpus N] the probe of the time budgets under -icount on one CPU and on four (a hog at a high
            level with a budget leaves a lower level its share; the boost of a request stays and a
            notification's goes with the budget)
  budget-journal the probe of the overruns in init's journal under -icount: one line in each 10 s for a budget that overruns in every period, none for one that does not
  never-policy [breaks] the probe of the policy for a silent service on the image kind of AWS: a service that is never restarted is kept and recovers, one that stays silent resets the machine after a shortened window, a restarted one is killed; with `breaks` the kill of every silent service must fail it
  watch-slow [breaks]  init on a very slow machine: no healthy service is found silent, a spinning one is
  late-connect [breaks] the probe of services whose loops start later than the watchdog's deadline after their REGISTER (a CONNECT init holds back, a long start of the loop): none is found silent; with `breaks` each of the two fixes undone must fail it and the host tests
  uart-mirror base|on|break-write  measure console output under a two-CPU log storm and check the reader mapping
  log-quiet [icount|tcg] the quiet probe of the kernel log's wake: an idle system for 10 s wakes the console driver at most 12 times with no overrun of its budget, and the latency of a line after its write is printed
  log-wake-break the kernel built with break-log-wake (irq_ack of the log's binding looks at no ring) must fail the kernel test of the arming; break-log-post (no post at all) must fail console-flood
  budget-breaks the deliberate breaks of the time budgets fail the probe, the kernel tests and the host tests
  budget-break-unbound the share probe of the network service fails on the image with no budget bound
  its-breaks the deliberate breaks of the ITS command counter and the portions of teardown fail their host tests
  rp1-window-breaks the planted faults of the RAM kept from the RP1's USB and of its window
  uart-breaks the deliberate break of the driver (break-uart-poll) fails the host test of the polled 16550
  aws       the disk of the EFI loader on EC2 with guards: check, image, boot, dump, neighbour, clean, sweep
  help      this text";

/// The commands whose guest programs and expectations follow the screen's mode: a run of one of
/// them may name a mode with `--screen WIDTHxHEIGHT` (or `STAFETO_SCREEN`); the others run the
/// default mode, 640 by 400, and refuse another.
/// The other screen the jobs of `ci` run the display probes on: 1024 by 768 points, 768 pages.
const LARGE_SCREEN: proto_gpu::Mode = proto_gpu::Mode::new(1024, 768);

const SCREEN_AWARE: &[&str] = &[
    "gpu-probe",
    "comp-probe",
    "frame-probe",
    "display-probe",
    "deqp",
];

/// Takes `--screen WIDTHxHEIGHT` out of `args` (the mode of the display of this run, QEMU's
/// `xres` and `yres` of the device, which the driver reads) and sets `STAFETO_SCREEN` from it;
/// a mode that the display service does not support, or a command that has not been made to
/// follow the mode, is refused here and not by a probe that fails halfway.
fn take_screen_option(args: &mut Vec<String>) -> Result<(), String> {
    if let Some(at) = args.iter().position(|a| a == "--screen") {
        let value = args
            .get(at + 1)
            .cloned()
            .ok_or("--screen takes WIDTHxHEIGHT, for example --screen 1024x768")?;
        args.drain(at..=at + 1);
        // SAFETY: xtask is single-threaded here, before any command started a thread.
        unsafe { std::env::set_var(qemu::SCREEN_VARIABLE, value) };
    }
    let mode = match std::env::var(qemu::SCREEN_VARIABLE) {
        Ok(text) => {
            qemu::parse_screen(&text).map_err(|why| format!("{}: {why}", qemu::SCREEN_VARIABLE))?
        }
        Err(_) => return Ok(()),
    };
    screen_allowed(args.first().map_or("", String::as_str), mode)
}

/// Whether `command` may run a screen of `mode`: the default mode for every command, another
/// for the commands of `SCREEN_AWARE` only.
fn screen_allowed(command: &str, mode: proto_gpu::Mode) -> Result<(), String> {
    if mode != proto_gpu::Mode::DEFAULT && !SCREEN_AWARE.contains(&command) {
        return Err(format!(
            "{command:?} runs the default screen of {}x{} only; the commands that take --screen are {}",
            proto_gpu::Mode::DEFAULT.width,
            proto_gpu::Mode::DEFAULT.height,
            SCREEN_AWARE.join(", ")
        ));
    }
    Ok(())
}

/// `STAFETO_HOST_LOAD=N`: N threads that keep host CPUs busy while the command runs, to see what a
/// loaded host does to a probe (a run of the probe workflow on a GitHub runner names it in `env`).
fn spin_threads() {
    let threads: usize = std::env::var("STAFETO_HOST_LOAD")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    for _ in 0..threads {
        std::thread::spawn(|| {
            let mut x = 1u64;
            loop {
                x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
        });
    }
}

fn main() {
    spin_threads();
    if let Err(error) = workspace_root() {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
    if let Err(error) = parse_layered_root(std::env::var("STAFETO_LAYERED_ROOT").ok().as_deref()) {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = take_screen_option(&mut args) {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
    armed::take_option(&mut args);
    let result = match args.first().map(String::as_str) {
        Some("checked-lld") => checked_lld::run(&args[1..]),
        Some("build") => build(Variant::Normal).map(|_| ()),
        Some("aws") => aws::run(&args[1..]),
        Some("pi5") => pi5::run(&args[1..]),
        Some("pi5-dialog") => pi5::dialog(),
        Some("pi5-rp1") => pi5::rp1_qemu(&args[1..]),
        Some("pi5-dialog-break") => pi5::dialog_break(),
        Some("pi5-feed") => pi5::feed(&args[1..]),
        Some("pi5-ssh") => pi5_ssh::run(&args[1..]),
        Some("efi") => efi::run(&args[1..]),
        Some("efi-breaks") => efi::breaks(),
        Some("efi-ladder") => efi_ladder::run(&args[1..]),
        Some("safe-mode") => safe_mode::run(&args[1..]),
        Some("ena-breaks") => ena_breaks(),
        Some("debug-rule-breaks") => host_breaks::debug_rule_breaks(),
        Some("nvme-breaks") => nvme_breaks(),
        Some("datafs-breaks") => datafs_breaks(&args[1..]),
        Some("cache-generation-breaks") => cache_generation_breaks(),
        Some("data-image") => data_image::run(&args[1..]),
        Some("nvme-persist") => store_probe::nvme_persist(&args[1..]),
        Some("uart-breaks") => uart_breaks(),
        Some("rp1-window-breaks") => rp1_window_breaks(),
        Some("its-int") => its_int(),
        Some("its-drop") => its_drop(),
        Some("its-lpis") => its_lpis(),
        Some("its-breaks") => its_breaks(),
        Some("seed-breaks") => seed_breaks(),
        Some("cmd-queue-break") => smp_stacks::cmd_queue_break(),
        Some("reclaim-break") => smp_stacks::reclaim_break(),
        Some("fp-switch-break") => smp_stacks::fp_switch_break(),
        Some("smp-stacks") => smp_stacks::smp_stacks(),
        Some("device-tree") => device_tree::run(),
        Some("console-strip-break") => console_strip_break(),
        Some("random-breaks") => entropy::random_breaks(),
        Some("random-restart-breaks") => entropy::random_restart_breaks(),
        Some("entropy-seed") => entropy::seed_probe(),
        Some("its-slow") => its_slow(),
        Some("its-mapped") => its_mapped(),
        Some("lpi-gate") => lpi_gate::run(),
        Some("llq-kernel") => llq_kernel(),
        Some("watchdog") => match args.get(1).map(String::as_str) {
            None => watchdog_probe::probes(),
            Some("breaks") => watchdog_probe::breaks(),
            Some(other) => Err(format!("watchdog: unknown argument {other}")),
        },
        Some("lazy-kernel") => lazy_kernel(),
        Some("quota-refund") => quota_refund(),
        Some("debug-breaks") => debug_breaks::run(args.get(1).map(String::as_str)),
        Some("suspend-continuation") => suspend_continuation(),
        Some("shell-level") => shell_level(),
        Some("sctlr-cpus") => sctlr_cpus(),
        Some("map-hold") => map_hold(),
        Some("efi-time") => efi::time(),
        Some("efi-tpm") => efi_tpm::run(),
        Some("vpn-writes") => vpn_writes::run(&args[1..]),
        Some("efi-identity") => match args.get(1).map(String::as_str) {
            None => efi_tpm::identity().and_then(|()| efi_vpn::run()),
            Some("loader") => efi_tpm::identity(),
            Some("vpn") => efi_vpn::run(),
            Some("break-key") => efi_vpn::break_key(),
            Some(_) => Err("usage: cargo xtask efi-identity [loader|vpn|break-key]".into()),
        },
        Some("efi-vz") => efi::vz(),
        Some("efi-fixtures") => efi::fixtures(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("kani") => kani(),
        Some("fuzz") => fuzz(&args[1..]),
        Some("interleave") => run_cmd(&mut build_script(root().join("tools/interleave.py"))),
        Some("rta") => rta::run(),
        Some("evidence") => evidence::command(&args[1..]),
        Some("test") => jobs::parse_jobs("test", &args[1..]).and_then(test),
        Some("kernel-test") if args.get(2).is_some_and(|a| a == "icount-stamps-detail") => {
            qemu::machine(args.get(1)).and_then(detail_holds)
        }
        Some("kernel-test") => {
            let variant = if args.get(2).is_some_and(|a| a == "trace") {
                Variant::Trace
            } else if args.get(2).is_some_and(|a| a == "icount") {
                Variant::TestIcount
            } else if args.get(2).is_some_and(|a| a == "icount-stamps") {
                Variant::TestIcountStamps
            } else if args.get(2).is_some_and(|a| a == "stamps-pc") {
                Variant::TestStampsPc
            } else if args.get(2).is_some_and(|a| a == "icount-stamps-pc") {
                Variant::TestIcountStampsPc
            } else if args.get(2).is_some_and(|a| a == "icount-its-slow") {
                Variant::TestIcountItsSlow
            } else if args.get(2).is_some_and(|a| a == "icount-its-loop") {
                Variant::TestIcountItsLoop
            } else {
                Variant::Test
            };
            qemu::machine(args.get(1)).and_then(|m| kernel_tests(m, variant).map(|_| ()))
        }
        Some("init-test") => {
            let icount = args.get(2).is_some_and(|a| a == "icount");
            qemu::machine(args.get(1)).and_then(|m| init_tests(m, icount).map(|_| ()))
        }
        Some("smp-boot") => smp_boots(),
        Some("smp-probe") => smp_probes(args.get(1)),
        Some("s5x-hvf") => s5x_last_step(),
        Some("smp-left-out") => smp_left_out(),
        Some("smp-split-redist") => smp_split_redist(),
        Some("smp-32") => smp_32(),
        Some("smp-cpu-on") => smp_cpu_on(),
        Some("smp-cpu-check") => smp_cpu_check(),
        Some("smp-console") => smp_console(),
        Some("smp-window") => smp_window(),
        Some("smp-idle-bell") => smp_idle_bell(),
        Some("smp-test-breaks") => smp_test_breaks(),
        Some("svc-break-start-watch") => svc_break_start_watch(),
        Some("smp-asid") => smp_asid(args.get(1).map(String::as_str)),
        Some("smp-hvf") => smp_hvf(),
        Some("smp-check") => smp_check::command(&args[1..]),
        Some("smp-measure") => smpmeasure::run(&args[1..]),
        Some("probe") => probes(&args[1..]),
        Some("gdb") => gdb(),
        Some("ci") => {
            let run = ci::run(&args[1..]);
            release_cached_private_images(run.is_err());
            run
        }
        Some("ci-deep") => ci::deep(&args[1..]),
        Some("ci-lint") => ci::lint_part(&args[1..]),
        Some("crate-breaks") => crate_breaks::run(&args[1..]),
        Some("ci-scope") => ci_scope::run(&args[1..]),
        Some("ci-weights") => ci::weights::run(&args[1..]),
        Some("wcet") => wcet::run(&args[1..]),
        Some("hvf") => hvf(),
        Some("vz") => vz::run(),
        Some("smp-vz") => vz::smp_boot(),
        Some("smp-asid-vz") => vz::smp_asid(),
        Some("budget-hog") => budget_hog::run(&args[1..]),
        Some("service-budget") => service_budget::run(&args[1..]),
        Some("budget-breaks") => budget_hog::breaks(),
        Some("lent-breaks") => budget_hog::lent_breaks(),
        Some("stint-visit-break") => {
            budget_hog::stint_visit_host_break().and_then(|()| budget_hog::stint_visit_break())
        }
        Some("budget-break-unbound") => budget_hog::unbound_break(),
        Some("budget-journal") => budget_journal::run(&args[1..]),
        Some("never-policy") => match args.get(1).map(String::as_str) {
            None => never_policy::run(&args[1..]),
            Some("breaks") => never_policy::breaks(),
            Some(other) => Err(format!("never-policy: unknown argument {other:?}")),
        },
        Some("watch-slow") => match args.get(1).map(String::as_str) {
            Some("breaks") => watch_slow::breaks(),
            _ => watch_slow::run(&args[1..]),
        },
        Some("late-connect") => match args.get(1).map(String::as_str) {
            None => late_connect::run(&args[1..]),
            Some("breaks") => late_connect::breaks(),
            Some(other) => Err(format!("late-connect: unknown argument {other:?}")),
        },
        Some("log-quiet") => log_quiet::run(&args[1..]),
        Some("uart-mirror") => log_quiet::mirror(&args[1..]),
        Some("log-wake-break") => log_quiet::breaks(),
        Some("rtbench") => match &args[1..] {
            [flag, minutes, placing @ ..] if flag == "--minutes" => minutes
                .parse::<u64>()
                .ok()
                .filter(|&minutes| (1..=600).contains(&minutes))
                .ok_or_else(|| "rtbench --minutes expects 1..=600".to_owned())
                .and_then(|minutes| {
                    let placing = match placing {
                        [] => rtbench2::Placing::Concurrent,
                        [flag] if flag == "--serial" => rtbench2::Placing::Serial,
                        [flag] if flag == "--concurrent" => rtbench2::Placing::Concurrent,
                        _ => {
                            return Err(
                                "usage: rtbench --minutes N [--serial|--concurrent]".to_owned()
                            );
                        }
                    };
                    rtbench2::run(minutes, placing)
                }),
            [flag, rest @ ..] if flag == "--short" => {
                let how = match rest {
                    [] => Ok(rtbench2::Short::Plain),
                    [icount] if icount == "--icount" => Ok(rtbench2::Short::Icount),
                    [icount, marks] if icount == "--icount" && marks == "--marks" => {
                        Ok(rtbench2::Short::Marks)
                    }
                    _ => Err("usage: rtbench --short [--icount [--marks]]".to_owned()),
                };
                how.and_then(|how| relibc().and_then(|()| rtbench2::short(how)))
            }
            rest => rtbench::run(rest),
        },
        Some("rtbench-check") => rtbench_check::run(&args[1..]),
        Some("ext4ro") => ext4ro_probe(),
        Some("ramfs") => ramfs_probe(),
        Some("relibc") => relibc(),
        Some("libcxx") => libcxx(),
        Some("cxx-probe") => cxx_probe::probe(&qemu::VIRT),
        Some("mesa") => mesa(),
        Some("mesa-reference") => mesa_reference(),
        Some("weston") => weston(),
        Some("deqp") => deqp::probe(&qemu::VIRT_1G, &args[1..]),
        Some("deqp-reference") => deqp::reference(&args[1..]),
        Some("gles-pbuffer") => gles_pbuffer::probe(&qemu::VIRT_1G),
        Some("gles-window") => gles_window::probe(&qemu::VIRT_1G),
        Some("gles-probe") => gles_probe::command(&args[1..], &qemu::VIRT_1G),
        Some("os-test") => match &args[1..] {
            [flag, rest @ ..] if flag == "--layered" || flag == "--data" => {
                jobs::parse_jobs("os-test", rest)
                    .and_then(|jobs| ostest::run_variant(flag == "--layered", jobs))
            }
            [flag, rest @ ..] if flag == "--full-basic" => {
                jobs::parse_jobs("os-test --full-basic", rest).and_then(ostest::run_full_basic)
            }
            [flag, name] if flag == "--one" => ostest::run_one(name),
            [flag, name, rest @ ..] if flag == "--suite" => {
                jobs::parse_jobs("os-test --suite", rest)
                    .and_then(|jobs| ostest::run_suite(name, jobs))
            }
            rest => jobs::parse_jobs("os-test", rest).and_then(ostest::run_in_budget),
        },
        Some("os-test-headers") => os_test_headers(&args[1..]),
        Some("data-save") => openposix::data_save(),
        Some("open-posix") => {
            // `--data` first: the file-related tests with their scratch files on the data volume.
            let (data, args) = match &args[1..] {
                [flag, rest @ ..] if flag == "--data" => (true, rest),
                rest => (false, rest),
            };
            // `--layered`: the suite on the layered root.
            let (layered, args) = match args {
                [flag, rest @ ..] if flag == "--layered" => (true, rest),
                rest => (false, rest),
            };
            let (select, rest) = match args {
                [flag, rest @ ..] if flag == "--full" => (openposix::Select::Full, rest),
                [flag, rest @ ..] if flag == "--files" => (openposix::Select::Files, rest),
                [flag, prefix, rest @ ..] if flag == "--only" => {
                    (openposix::Select::Prefix(prefix.clone()), rest)
                }
                rest => (openposix::Select::Pinned, rest),
            };
            jobs::parse_jobs("open-posix", rest).and_then(|jobs| {
                if layered {
                    openposix::run_layered(select, jobs)
                } else if data {
                    openposix::run_data(select, jobs)
                } else {
                    openposix::run(select, jobs)
                }
            })
        }
        Some("posix-map") => match args.get(1).map(String::as_str) {
            None => posix_map_probe(),
            Some("big") => posix_map_big_probe(),
            Some(other) => Err(format!("posix-map: unknown argument {other}")),
        },
        Some("libc-so") => libc_so(),
        Some("libc-names") => libc_names::command(&args[1..]),
        Some("kit-probe") => match args.get(1).map(String::as_str) {
            None => posix_net::kit_probe(),
            Some("break-tls-gap") => posix_net::kit_probe_break_tls_gap(),
            Some(_) => Err("kit-probe [break-tls-gap]".to_owned()),
        },
        Some("start-stack") => wcet::start_stack(),
        Some("build-kit") => match &args[1..] {
            [dir] => build_kit(Path::new(dir)),
            _ => Err("usage: cargo xtask build-kit DIR".into()),
        },
        Some("posix-so") => match args.get(1).map(String::as_str) {
            None => posix_so_run(false, false),
            // Instructions count as time, so the times of the spawns repeat.
            Some("icount") => posix_so_run(true, false),
            Some("steps") => posix_so_run(true, true),
            Some("tls-break") => posix_so_tls_break(),
            Some("tls-mark") => posix_so_tls_mark(),
            Some(other) => Err(format!(
                "posix-so takes icount, steps, tls-break or tls-mark: {other}"
            )),
        },
        Some("posix-el2") => posix_el2_probes(),
        Some("posix-resources") if args.get(1).map(String::as_str) == Some("breaks") => {
            (0..POSIX_RESOURCES_BREAK_PARTS).try_for_each(posix_resources_breaks)
        }
        Some("posix-resources") => posix_resources_probe(),
        Some("posix-sync") => posix_sync_probe(),
        Some("layer-names") => layer_c_names(),
        Some("coverage") => coverage::run(&args[1..]),
        Some("relibc-hello") => relibc_hello_probe(),
        Some("posix-files") if args.len() > 1 => libc_test::run_suite(&args[1..], true),
        Some("posix-files") => posix_files_probe(),
        Some("ramfs-cleanup") => ramfs_cleanup_probe(),
        Some("ramfs-gc") => ramfs_gc_probe(),
        Some("image-gates") => image_gates_probe(false, false),
        Some("image-gates-steps") => image_gates_probe(true, false),
        Some("image-gates-normal-steps") => image_gates_probe(true, true),
        Some("loader-abort") => loader_abort_probe(false),
        Some("loader-info") => loader_info_probe(),
        Some("loader-abort-steps") => loader_abort_probe(true),
        Some("posix-files-steps") => posix_files_run(true),
        Some("posix-data-steps") => posix_files_run_profile(true, true),
        Some("posix-math") => posix_math_probe(),
        Some("posix-park") => posix_park_probe(),
        Some("posix-fifo") => posix_fifo_probe(),
        Some("posix-fifo-steps") => posix_fifo_run(true),
        Some("posix-spawn-churn") => posix_spawn_churn_probe(&qemu::VIRT),
        Some("posix-shares") => posix_shares_probe(&qemu::VIRT),
        // STAFETO_MACHINE names the machine (qemu::MACHINES), for instance
        // `HVF GICv3`; STAFETO_SMP gives it CPUs.
        Some("posix-procs") => {
            let named = std::env::var("STAFETO_MACHINE").ok();
            qemu::machine(named.as_ref()).and_then(|machine| {
                if args[1..] == ["kept-break"] {
                    return posix_procs_kept_break(machine);
                }
                if args[1..] == ["clock-break"] {
                    return posix_procs_clock_break(machine);
                }
                if args[1..] == ["fork-stop-break"] {
                    return posix_procs_fork_stop_break(machine);
                }
                if args[1..] == ["deferred-stop-break"] {
                    return posix_procs_deferred_stop_break(machine);
                }
                if args[1..] == ["fork-lock-break"] {
                    return posix_procs_fork_lock_break(machine);
                }
                if args[1..] == ["free"] {
                    return posix_procs_free(machine);
                }
                posix_procs_count(&args[1..]).and_then(|count| posix_procs_repeat(machine, count))
            })
        }
        Some("posix-lifetimes") => posix_lifetimes_probe(&qemu::VIRT),
        Some("posix-lock-lifecycle-rules") => {
            posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Rules)
        }
        Some("posix-lock-core") => posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Core),
        Some("posix-lock-pages") => posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Pages),
        Some("posix-lock-queue-core") => posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Fifo),
        Some("posix-lock-ring") => posix_lock_ring_probe(&qemu::VIRT),
        Some("loader-channels") => loader_channels_probe(),
        Some("posix-poll") if args.get(1).map(String::as_str) == Some("breaks") => {
            posix_poll_breaks()
        }
        Some("posix-poll") => posix_poll_probe(),
        Some("layer-probe") => layer_probe::dispatch(&args[1..]),
        Some("posix-fdx") => posix_fdx::probe(&args[1..]),
        Some("posix-fdx-steps") => posix_fdx::steps(),
        Some("posix-fdx-breaks") => posix_fdx::breaks(),
        Some("wl-pair") => wl_pair::run(&args[1..]),
        Some("posix-sock") => posix_sock_probe(),
        Some("posix-sock-steps") => posix_sock_steps(),
        Some("posix-ipc") => posix_ipc_probe(),
        Some("posix-ipc-steps") => posix_ipc_steps(),
        Some("posix-ipc-break-sem-lock") => posix_ipc_sem_lock_break(),
        Some("posix-ipc-break-fork-ended") => posix_ipc_fork_ended_break(),
        Some("posix-pty") => posix_pty_probe(),
        Some("posix-tty-control-steps") => posix_tty_control_steps(),
        Some("posix-pty-steps") => posix_pty_probe_in(true),
        Some("posix-jobs") => posix_jobs_probe(),
        Some("process-steps") => match &args[1..] {
            [] => process_steps(&qemu::VIRT_2G, 7, false),
            [grid] if grid == "grid" => process_steps(&qemu::VIRT_2G, 7, true),
            [n, machine @ ..] if machine.len() <= 1 => n
                .parse()
                .ok()
                .filter(|n| (1..=7).contains(n))
                .ok_or_else(|| "process-steps expects 1..=7 branches".to_owned())
                .and_then(|n| {
                    let machine = match machine.first() {
                        Some(name) => qemu::machine(Some(name))?,
                        None => &qemu::VIRT_2G,
                    };
                    process_steps(machine, n, false)
                }),
            _ => Err("process-steps [grid | branches [machine]]".to_owned()),
        },
        Some("smp-speedup") => smp_speedup::command(args.iter().any(|a| a == "--gate")),
        Some("smp-speedup-efi") => smp_speedup::on_efi(&args[1..]),
        Some("smp-speedup-hvf") => smp_speedup::on_hvf(args.iter().any(|a| a == "--gate")),
        Some("relibc-threads") => match args.get(1).map(String::as_str) {
            None => relibc_threads_probe(&qemu::VIRT),
            Some("break-create-waits-child") => relibc_threads_break_probe(),
            Some("breaks") => relibc_threads_lazy_breaks(),
            Some("break-timer-gone") => relibc_threads_timer_break(TIMER_GONE_BREAK),
            Some("break-timer-section") => relibc_threads_timer_break(TIMER_SECTION_BREAK),
            Some(_) => Err("relibc-threads [break-create-waits-child | breaks | break-timer-gone | break-timer-section]"
                .to_owned()),
        },
        Some("sporadic-probe") => sporadic_probe(),
        Some("sched-recipe") => sched_recipe(),
        Some("sched-load") => net_try::sched_load::command(&args[1..]),
        Some("core") => core_dump::command(&root(), &args[1..]),
        Some("core-probe") => match args.get(1).map(String::as_str) {
            None => core_probe(),
            Some("breaks") => core_probe_breaks(),
            Some(_) => Err("core-probe [breaks]".to_owned()),
        },
        Some("relibc-threads-hvf") => match hvf_host() {
            Ok(()) => relibc_threads_probe(&qemu::HVF_V3),
            Err(why) => {
                println!("relibc-threads-hvf: skipped: {why}");
                Ok(())
            }
        },
        Some("posix-cancel-input") => posix_cancel_input_probe(false),
        Some("posix-cancel-input-vz") => posix_cancel_input_probe(true),
        Some("posix-threads") => posix_thread_probe(false),
        Some("posix-threads-vz") => posix_thread_probe(true),
        Some("posix-threads-stat-break") => posix_thread_stat_break(),
        Some("posix-threads-spread-breaks") => posix_thread_spread_breaks(),
        Some("posix-threads-handler-breaks") => posix_thread_handler_breaks(),
        Some("posix-threads-break-lock-hook") => posix_thread_lock_hook_break(),
        Some("posix-threads-break-lock-wait") => posix_thread_lock_wait_break(),
        Some("posix-threads-hvf") => posix_thread_probe_hvf(),
        Some("posix-abi") => posix_abi_probe(),
        Some("posix-abi-strict") => posix_abi_strict(),
        Some("posix-shared") => posix_shared_probe(),
        Some("posix-input") => posix_input_probe(false),
        Some("posix-input-vz") => posix_input_probe(true),
        Some("posix-interrupt") => posix_interrupt_probe(false),
        Some("posix-interrupt-vz") => posix_interrupt_probe(true),
        Some("console-restart-vz") => vz::console_restart(),
        Some("console-early-exit-vz") => vz::console_early_exit(),
        Some("clock-vz") => vz::clock(),
        Some("busybox") => busybox_probe(),
        Some("ash") => ash_probe(),
        Some("ash-shell") => ash_shell(),
        Some("dist") => release::dist(),
        Some("image-variants") => image_variants::command(&args[1..]),
        Some("aws-layered-check") => {
            if args[1..] == ["--stage-disks"] {
                aws_release_disks()
            } else {
                aws_layered_check()
            }
        }
        Some("release-build") => release::build_command(&args[1..]),
        Some("release-check") => release::check_command(&args[1..]),
        Some("release-pack") => release::pack_command(&args[1..]),
        Some("ash-shell-exit") => ash_shell_exit(),
        Some("ramfs-room") => ramfs_room::ramfs_room(args.get(1).is_some_and(|a| a == "break")),
        Some("bash-shell-exit") => bash_dialog::bash_shell_exit(),
        Some("bash-dialog") => bash_dialog::bash_dialog(),
        Some("ash-dialog") => ash_dialog(),
        Some("libc-test") => libc_test::run(&args[1..]),
        Some("busybox-tests") => busybox_tests::run(&args[1..]),
        Some("image") => base_image::command(&args[1..]),
        Some("image-listing") => image_listing::command(&args[1..]),
        Some("kernel-size") => kernel_size::command(&args[1..]),
        Some("packages") => packages_command(args.get(1).map(String::as_str)),
        Some("keys") => keys::command(&args[1..]),
        Some("pkg-build") => pkg::command(&args[1..]),
        Some("pkg-repro") => pkg_repro::command(&args[1..]),
        Some("repo") => repo::command(&args[1..]),
        Some("pkg-identity") => pkg_probes::identity(),
        Some("dist-licenses") => pkg_probes::dist_licenses(),
        Some("pkg-ci") => pkg_probes::ci(args.get(1).map(String::as_str)),
        Some("abi") => abi_fingerprint::command(&args[1..]),
        Some("pkg-sign") => pkg_sign::sign_command(&args[1..]),
        Some("image-repack") => pkg_sign::repack_command(&args[1..]),
        Some("init-reserve") => init_reserve::check(),
        Some("netd-quota") => netd_quota::check(),
        Some("nano-dialog") => nano_dialog::nano_dialog(),
        Some("vi-dialog") => vi_dialog::vi_dialog(),
        Some("htop-dialog") => htop_dialog::htop_dialog(),
        Some("cpus-dialog") => args
            .get(1)
            .map_or(Ok(SMP_CPUS), |n| {
                n.parse().map_err(|_| format!("{n}: not a number"))
            })
            .and_then(cpus_dialog::cpus_dialog),
        Some("script-exec") => script_exec::script_exec(args.get(1).is_some_and(|a| a == "breaks")),
        Some("ncdu-dialog") => ncdu_dialog::ncdu_dialog(),
        Some("proc-budgets") if args.get(1).is_some_and(|a| a == "breaks") => {
            proc_budgets::breaks()
        }
        Some("proc-budgets") => proc_budgets::proc_budgets(),
        Some("doom-headless") => qemu::machine(args.get(1)).and_then(doom::doom_headless),
        Some("doom-probe") => qemu::machine(args.get(1)).and_then(doom::doom_probe),
        Some("doom-measure") => qemu::machine(args.get(1)).and_then(doom::doom_measure),
        Some("doom") => doom::doom_window(&args[1..]),
        Some("ls") => ls_probe(),
        Some("posix-tty") => posix_tty_probe(false, false),
        Some("posix-tty-vz") => posix_tty_probe(true, false),
        Some("posix-tty-steps") => posix_tty_probe(false, true),
        Some("tty") => tty_probe(false),
        Some("console-lines") => console_lines::probe(),
        Some("console-flood") => console_flood::probe(),
        Some("profile") => pc_profile::profile(&args[1..]),
        Some("wake-latency") => wake_latency::check(&args[1..]),
        Some("pc-profile") => pc_profile::probe(),
        Some("pc-capture") => pc_profile::capture(),
        Some("trace-timeline") => pc_profile::timeline(),
        Some("trace-tail") => pc_profile::tail(),
        Some("pc-breaks") => pc_profile::breaks(),
        Some("pc-identity") => pc_profile::identity(&args[1..]),
        Some("pc-identity-break") => pc_profile::identity_break(),
        Some("stamps-detail-probe") => detail_holds(&qemu::VIRT),
        Some("detail-breaks") => detail_breaks(),
        Some("tty-vz") => tty_probe(true),
        Some("entropy") => match args.get(1).map(String::as_str) {
            None => entropy::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                entropy::probe(&qemu::HVF_V3)?;
                entropy::probe(&qemu::HVF_V2)
            }),
            Some(_) => Err("entropy [--hvf]".to_owned()),
        },
        Some("entropy-vz") => entropy::probe_vz(),
        Some("pci-walk") => pci_walk::command_qemu(&args[1..]),
        Some("pci-walk-vz") => pci_walk::command(&args[1..]),
        Some("blk-probe") => blk_probe::command(&args[1..]),
        Some("sd-probe") => sd_probe::probe(),
        Some("sd-breaks") => sd_probe::breaks(),
        Some("data-probe") => data_probe::command(&args[1..]),
        Some("data-crash") => data_probe::crash(&args[1..]),
        Some("store-probe") => store_probe::command(&args[1..]),
        Some("store-crash") => store_probe::crash(&args[1..]),
        Some("init-wait") => init_wait::command(&args[1..]),
        Some("pkg-slot") => pkg_slot::command(&args[1..], &qemu::VIRT),
        Some("pkg-probe") => pkg_probe::command(&args[1..]),
        Some("comp-probe") => match args.get(1).map(String::as_str) {
            None => comp_probe::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                comp_probe::probe(&qemu::HVF_V3)?;
                comp_probe::probe(&qemu::HVF_V2)
            }),
            Some("breaks") => comp_probe::breaks(&qemu::VIRT),
            Some(_) => Err("comp-probe [--hvf | breaks]".to_owned()),
        },
        Some("comp-late-probe") => comp_probe::late(&qemu::VIRT),
        Some("focus-probe") => match args.get(1).map(String::as_str) {
            None => focus_probe::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                focus_probe::probe(&qemu::HVF_V3)?;
                focus_probe::probe(&qemu::HVF_V2)
            }),
            Some("top") => focus_probe::top(&qemu::VIRT),
            Some(_) => Err("focus-probe [--hvf | top]".to_owned()),
        },
        Some("lvgl-probe") => match args.get(1).map(String::as_str) {
            None => lvgl::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                lvgl::probe(&qemu::HVF_V3)?;
                lvgl::probe(&qemu::HVF_V2)
            }),
            Some(_) => Err("lvgl-probe [--hvf]".to_owned()),
        },
        Some("lvgl") => lvgl::window(&args[1..]),
        Some("desk") => desk::window(&args[1..]),
        Some("frame-image") => frame_image::images(),
        Some("frame-loads") => frame_image::loads(&args[1..]),
        Some("frame-probe") => frame_probe::probe(&args[1..]),
        Some("gpu-probe") => match args.get(1).map(String::as_str) {
            None => gpu_probe::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                gpu_probe::probe(&qemu::HVF_V3)?;
                gpu_probe::probe(&qemu::HVF_V2)
            }),
            Some("refuse") => gpu_probe::refuse(&qemu::VIRT),
            Some(_) => Err("gpu-probe [--hvf | refuse]".to_owned()),
        },
        Some("net") => net::run(&args[1..]),
        Some("wgd-probe") => net_probe::wgd(&args[1..]),
        Some("net-wgd") => net_probe::net_wgd(&args[1..]),
        Some("wgd-flood") => net_probe::wgd_flood(&args[1..]),
        Some("wgd-idle") => net_probe::wgd_idle(&args[1..]),
        Some("wgd-burst") => net_probe::wgd_burst(&args[1..]),
        Some("net-probe") => net_probe::command(&args[1..]),
        Some("net-census") => net_probe::net_census(&args[1..]),
        Some("net-curl") => net_curl::command(&args[1..]),
        Some("otel-live") => otel_live::command(&args[1..]),
        Some("net-ssh") => net_ssh::command(&args[1..]),
        Some("debug-image") => debug_image::command(&args[1..]),
        Some("debug-run") => debug_image::run(&args[1..]),
        Some("debug-probe") => debug_probe::command(&args[1..]),
        Some("debug-serial") => debug_serial::command(),
        Some("debug") => debug_command::command(&args[1..]),
        Some("users") => users::command(&args[1..]),
        Some("reboot") => reboot::run(&args[1..]),
        Some("nginx-probe") => nginx_probe::command(&args[1..]),
        Some("nginx-bench") => nginx_bench::command(&args[1..]),
        Some("net-bench") => net_bench::command(&args[1..]),
        Some("net-trace") => net_trace::command(&args[1..]),
        Some("linux-guest") => linux_guest::command(&args[1..]),
        Some("net-vz") => net_vz::command(&args[1..]),
        Some("net-wget") => net_wget::command(&args[1..]),
        Some("net-ntp") => net_ntp::command(&args[1..]),
        Some("net-ec2-key") => net_ec2_key::command(&args[1..]),
        Some("net-cwrelay") => cwrelay_guest::command(&args[1..]),
        Some("disk-delay") => match &args[1..] {
            [] => nginx_cache::delayed().and_then(|()| net_try::delayed_root()),
            [mode] if mode == "root" => net_try::delayed_root(),
            [mode] if mode == "data" => nginx_cache::delayed(),
            _ => Err("usage: cargo xtask disk-delay [data|root]".into()),
        },
        Some("net-try") => net_try::command(&args[1..]),
        Some("boot-timeline") => boot_timeline_run::command(&args[1..]),
        Some("layer-load") => layer_load::command(&args[1..]),
        Some("layer-time") => layer_time::command(&args[1..]),
        Some("layer-cli") => layer_cli::command(&args[1..]),
        Some("switch-response") => switch_response::command(&args[1..]),
        Some("netd-demand") => netd_demand::command(&args[1..]),
        Some("net-ec2-key-imds") => net_ec2_key::imds_command(&args[1..]),
        Some("vpn-boot-data-imds") => vpn_boot_data::imds_command(&args[1..]),
        Some("vpn-boot-data") => vpn_boot_data::command(&args[1..]),
        Some("net-tls") => net_tls::command(&args[1..]),
        Some("probe-ca") => probe_ca::command(&args[1..]),
        Some("event-suites") => posix_net::event_suites(false),
        Some("rust-overflow") => posix_net::event_suites(true),
        Some("posix-net") => posix_net::command(&args[1..]),
        Some("fstack-probe") if args.get(1).map(String::as_str) == Some("device") => {
            fstack_device::command(&args[2..])
        }
        Some("fstack-probe") => fstack_probe::command(&args[1..]),
        Some("fast-probe") => fast_probe::command(&args[1..]),
        Some("input-probe") => match args.get(1).map(String::as_str) {
            None => input_probe::probe(&qemu::VIRT),
            Some("--hvf") => hvf_host().and_then(|()| {
                input_probe::probe(&qemu::HVF_V3)?;
                input_probe::probe(&qemu::HVF_V2)
            }),
            Some(_) => Err("input-probe [--hvf]".to_owned()),
        },
        Some("posix-random") => entropy::random_probe(&qemu::VIRT),
        Some("posix-random-steps") => entropy::random_steps(),
        Some("posix-random-restart") => entropy::random_restart(),
        Some("posix-random-rejoin-steps") => entropy::random_rejoin_steps(),
        Some("posix-random-net") => entropy::random_net(false),
        Some("posix-random-net-steps") => entropy::random_net(true),
        Some("posix-random-net-two") => entropy::random_net_two(false),
        Some("posix-random-net-two-steps") => entropy::random_net_two(true),
        Some("posix-display") => posix_display::probe(&qemu::VIRT),
        Some("data-posix") => data_posix::command(&args[1..], &qemu::VIRT),
        Some("layer-names-probe") => layer_names::command(&args[1..], &qemu::VIRT),
        Some("layer-steps") => layer_steps::command(&args[1..], &qemu::VIRT),
        Some("layer-reads") => layer_reads::command(&args[1..]),
        Some("layer-restart") => layer_restart::command(&args[1..], &qemu::VIRT),
        Some("layer-posix") => layer_posix::command(&args[1..], &qemu::VIRT),
        Some("layer-cut") if args.get(1).map(String::as_str) == Some("seal") => {
            layer_tamper::cut(&args[2..], &qemu::VIRT)
        }
        Some("layer-cut")
            if matches!(
                args.get(1).map(String::as_str),
                Some("freeze" | "rollback" | "squash" | "remove")
            ) =>
        {
            layer_cut_ops::cut(&args[1], &args[2..], &qemu::VIRT)
        }
        Some("layer-cut") => layer_posix::cut(&args[1..], &qemu::VIRT),
        Some("layer-tamper") if args.get(1).map(String::as_str) == Some("breaks") => {
            layer_tamper::breaks(&qemu::VIRT)
        }
        Some("layer-tamper") => layer_tamper::tamper(&qemu::VIRT),
        Some("posix-window") => posix_window::probe(&qemu::VIRT),
        Some("window-so") if args.get(1).map(String::as_str) == Some("breaks") => {
            window_so::breaks()
        }
        Some("window-so") => window_so::probe(&qemu::VIRT),
        Some("window-poll") if args.get(1).map(String::as_str) == Some("breaks") => {
            window_so::poll_breaks(&qemu::VIRT, args.get(2).map(String::as_str))
        }
        Some("window-poll") => window_so::poll(&qemu::VIRT),
        Some("desk-probe") => desk::command(&args[1..], &qemu::VIRT),
        Some("wfc-probe") => wfc::command(&args[1..], &qemu::VIRT),
        Some("wfd-probe") => wfd::probe(&qemu::VIRT),
        Some("display-probe") => display_probe::probe(&qemu::VIRT),
        Some("help") | None => {
            println!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    if let Err(e) = result {
        eprintln!("xtask: {e}");
        exit(1);
    }
}

fn workspace_root_from(directory: &Path) -> Result<PathBuf, String> {
    directory
        .ancestors()
        .find(|path| {
            ["Cargo.toml", "xtask/Cargo.toml", "tools/build-relibc.py"]
                .iter()
                .all(|marker| path.join(marker).is_file())
        })
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "{} is outside a stafeto source workspace",
                directory.display()
            )
        })
}

fn workspace_root() -> Result<PathBuf, String> {
    let directory =
        std::env::current_dir().map_err(|error| format!("current directory: {error}"))?;
    workspace_root_from(&directory)
}

fn root() -> PathBuf {
    workspace_root().expect("xtask requires a current stafeto source workspace")
}

/// A name that no other job of this run takes: the process and a count. Two jobs of one run that
/// name their scratch disk by the process alone would write the same file when they run together.
fn unique_id() -> String {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// Keep the writer's file beside the destination so the final rename is atomic.
/// Each thread needs its own file even when both build the same package.
fn publish<T>(to: &Path, write: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    let part = to.with_extension(format!("part-{}", unique_id()));
    let result = write(&part).and_then(|value| {
        std::fs::rename(&part, to).map_err(|e| format!("{}: {e}", to.display()))?;
        Ok(value)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(part);
    }
    result
}

fn copy_whole(from: &Path, to: &Path) -> Result<(), String> {
    publish(to, |part| {
        std::fs::copy(from, part).map_err(|e| format!("{}: {e}", from.display()))?;
        Ok(())
    })
}

/// Where cargo writes its builds: CARGO_TARGET_DIR when it is set, else
/// target/ of the workspace.
fn target_dir() -> PathBuf {
    target_dir_of(std::env::var_os("CARGO_TARGET_DIR"), &root())
}

/// target_dir with CARGO_TARGET_DIR as `var`: a relative directory is
/// taken from `root`, where xtask runs cargo.
fn target_dir_of(var: Option<OsString>, root: &Path) -> PathBuf {
    root.join(var.unwrap_or_else(|| "target".into()))
}

/// The file cargo builds for `package` on `triple` with `profile` under
/// the directory `target`.
fn cargo_output(target: &Path, triple: &str, profile: Profile, package: &str) -> PathBuf {
    target.join(triple).join(profile.dir()).join(package)
}

/// What `make` gives for `key`: made at the first call for `key` in this
/// run of xtask and kept in `made` for the calls after it.
fn once<K: PartialEq, T: Clone>(
    made: &Mutex<Vec<(K, T)>>,
    key: K,
    make: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let mut made = made.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, t)) = made.iter().find(|(k, _)| *k == key) {
        return Ok(t.clone());
    }
    let t = make()?;
    made.push((key, t.clone()));
    Ok(t)
}

fn kani() -> Result<(), String> {
    run_cmd(cargo().args(["kani", "--version"])).map_err(|e| {
        format!("Kani unavailable: run `cargo install --locked kani-verifier --version 0.68.0` and `cargo kani setup` (docs/kani.md): {e}")
    })?;
    run_cmd(cargo().args(["kani", "-p", "kcore", "--output-format", "terse"]))
}

/// The nightly used by the fuzz targets (the sanitizer build needs a nightly; this one builds the
/// tree, docs/fuzzing.md).
const FUZZ_TOOLCHAIN: &str = "nightly-2026-05-24";

/// The sets of fuzz targets of `fuzz/` that `cargo xtask fuzz SET` runs.
const FUZZ_SETS: &[(&str, &[&str])] = &[
    (
        "net",
        &[
            "frames_rx",
            "switch_route",
            "switch_ring",
            "dhcp_stack",
            "netd_conf",
        ],
    ),
    (
        "dns",
        &["dns_answer", "numeric_host", "hosts_file", "resolv_conf"],
    ),
    (
        "formats",
        &[
            "pkg_package",
            "pkg_index",
            "pkg_revoked",
            "pkg_verify",
            "pkg_small",
            "dynlink_elf",
            "fdt_tree",
            "sd_window",
            "sd_card",
        ],
    ),
    ("vpn", &["vpn_userdata"]),
    ("debug", &["gdb_session"]),
];

/// The longest input of a target of the sets `formats`, `vpn` and `debug`, the size the product reads (17 KiB for
/// the user data, whose limit is 16 KiB, so that the refusal is reached): a package up to
/// 2 MiB (the largest of the repository is 1.1 MiB), an index of 256 KiB, a revocation list of
/// 16 KiB (`REVOKED_FILE_MAX` of pkgd), the script of edits of a signature check, a library and a
/// program of 4 MiB together (`libc.so` is 3.5 MiB), a device tree of 256 KiB.
fn fuzz_max_len(target: &str) -> Option<u32> {
    Some(match target {
        "pkg_package" => 2 << 20,
        "pkg_index" => 256 << 10,
        "pkg_revoked" => 16 << 10,
        "pkg_verify" | "pkg_small" => 1024,
        "dynlink_elf" => 4 << 20,
        "fdt_tree" => 256 << 10,
        "sd_window" => 4 << 10,
        "sd_card" => 1024,
        "vpn_userdata" => 17 << 10,
        "gdb_session" => 16 << 10,
        _ => return None,
    })
}

/// The deliberate breaks of the parsers of the sets `formats`, `vpn` and `debug`: the cargo feature of the fuzz crate
/// and the target that must find it (`cargo xtask fuzz breaks`).
const FUZZ_BREAKS: &[(&str, &str)] = &[
    ("break-package-meta-size", "pkg_package"),
    ("break-index-repeats", "pkg_index"),
    ("break-revoked-repeats", "pkg_revoked"),
    ("break-verify-no-digest", "pkg_verify"),
    ("break-time-month-days", "pkg_small"),
    ("break-relocate-readonly", "dynlink_elf"),
    ("break-fdt-value-bounds", "fdt_tree"),
    ("break-vpn-userdata-duplicate-key", "vpn_userdata"),
    ("break-gdb-page", "gdb_session"),
    ("break-sd-window", "sd_window"),
    ("break-sd-card-pointer", "sd_card"),
];

/// `cargo xtask fuzz SET [--seconds N]`: each target of the set runs for N seconds (120) from its
/// seed corpus in a scratch corpus, and an input that crashed it fails the run (the file is left
/// in `fuzz/artifacts/TARGET/`). The set `dns` first checks that the copies of relibc source in
/// `fuzz/relibc-dns` are the source of the pin, and runs their tests. `cargo xtask fuzz breaks`
/// builds each target of `formats`, `vpn` and `debug` with a deliberate break of its parser (`FUZZ_BREAKS`) and fails
/// when a run does not end in a crash.
fn fuzz(args: &[String]) -> Result<(), String> {
    let usage = || {
        let mut names: Vec<&str> = FUZZ_SETS.iter().map(|(n, _)| *n).collect();
        names.push("breaks");
        format!(
            "usage: cargo xtask fuzz {{{}}} [--seconds N]",
            names.join("|")
        )
    };
    let set = args.first().ok_or_else(usage)?;
    let targets: Vec<(&str, Option<&str>)> = if set == "breaks" {
        FUZZ_BREAKS
            .iter()
            .map(|(feature, target)| (*target, Some(*feature)))
            .collect()
    } else {
        FUZZ_SETS
            .iter()
            .find(|(name, _)| name == set)
            .map(|(_, targets)| targets.iter().map(|t| (*t, None)).collect())
            .ok_or_else(usage)?
    };
    let seconds = match args.get(1).map(String::as_str) {
        None => 120,
        Some("--seconds") => args
            .get(2)
            .and_then(|n| n.parse::<u32>().ok())
            .ok_or_else(usage)?,
        Some(_) => return Err(usage()),
    };
    let toolchain = format!("+{FUZZ_TOOLCHAIN}");
    let dir = root().join("fuzz");
    run_cmd(
        Command::new("cargo")
            .args([&toolchain, "fuzz", "--version"])
            .current_dir(&dir),
    )
    .map_err(|e| {
        format!(
            "cargo-fuzz unavailable: run `cargo install cargo-fuzz --locked` (docs/fuzzing.md): {e}"
        )
    })?;
    if *set == "dns" {
        run_cmd(Command::new("python3").arg(dir.join("relibc-dns/check-pin.py")))?;
        run_cmd(
            Command::new("cargo")
                .args([&toolchain, "test"])
                .current_dir(dir.join("relibc-dns")),
        )?;
    }
    let mut failed = Vec::new();
    for (target, feature) in &targets {
        let corpus = dir.join("corpus").join(target);
        let _ = std::fs::remove_dir_all(&corpus);
        std::fs::create_dir_all(&corpus).map_err(|e| format!("{}: {e}", corpus.display()))?;
        let seeds = dir.join("seeds").join(target);
        for seed in std::fs::read_dir(&seeds).map_err(|e| format!("{}: {e}", seeds.display()))? {
            let seed = seed.map_err(|e| e.to_string())?.path();
            std::fs::copy(&seed, corpus.join(seed.file_name().unwrap()))
                .map_err(|e| format!("{}: {e}", seed.display()))?;
        }
        let artifacts = dir.join("artifacts").join(target);
        let _ = std::fs::remove_dir_all(&artifacts);
        let mut cmd = Command::new("cargo");
        cmd.args([&toolchain, "fuzz", "run"]).current_dir(&dir);
        if let Some(feature) = feature {
            cmd.args(["--features", feature]);
        }
        cmd.arg(target)
            .arg("--")
            .arg(format!("-max_total_time={seconds}"))
            .args(["-timeout=5", "-rss_limit_mb=4096"]);
        if let Some(max) = fuzz_max_len(target) {
            cmd.arg(format!("-max_len={max}"));
        }
        let result = run_cmd(&mut cmd);
        let crashes = std::fs::read_dir(&artifacts).map_or(0, |d| d.count());
        match feature {
            None if result.is_err() || crashes > 0 => failed.push(format!(
                "{target} ({crashes} inputs in fuzz/artifacts/{target})"
            )),
            Some(feature) if result.is_ok() || crashes == 0 => {
                failed.push(format!("{feature} was not found by {target}"));
            }
            Some(feature) => {
                println!("fuzz breaks: {feature} is found by {target} ({crashes} inputs)");
                let _ = std::fs::remove_dir_all(&artifacts);
            }
            None => {}
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} of {} fuzz targets failed: {}",
            failed.len(),
            targets.len(),
            failed.join(", ")
        ))
    }
}

fn cargo() -> Command {
    let mut c = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    c.current_dir(root());
    c
}

/// The time the build scripts of programs (`tools/build-*.py`) see as
/// `SOURCE_DATE_EPOCH`: 2026-01-01 00:00:00 UTC. A fixed number keeps the
/// bytes of a program the same from one build to the next (BusyBox and
/// OpenSSL write the time of the build into the program); the time of a
/// commit would change them with every commit. The environment of xtask
/// itself stays as it is, so the times of the files of an image and of the
/// table of a package do not move.
const PROGRAM_EPOCH: &str = "1767225600";

/// `python3 <script>` for a build script of programs, with the environment
/// that makes the build repeatable: `SOURCE_DATE_EPOCH=PROGRAM_EPOCH` (also
/// when the caller has set another) and `PYTHONHASHSEED=0` (the order in which
/// a script walks a set). Every `tools/build-*.py` that xtask starts goes
/// through here; the scripts they start inherit it.
fn build_script(script: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new("python3");
    if let Ok(exe) = std::env::current_exe() {
        c.env("STAFETO_XTASK", exe);
    }
    c.arg(script)
        .env("SOURCE_DATE_EPOCH", PROGRAM_EPOCH)
        .env("PYTHONHASHSEED", "0");
    c
}

/// The line of a cargo build that took `took`: the seconds (the wait for cargo's lock of the
/// target directory among them), the words of the command from the subcommand on, which name the
/// packages, the features and the profile (none named: `dev`), and in brackets the variables set
/// for it. None for every other command.
fn cargo_build_line(cmd: &Command, took: Duration) -> Option<String> {
    if Path::new(cmd.get_program()).file_stem()? != "cargo" {
        return None;
    }
    let words: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
    if !matches!(words.first()?.as_ref(), "build" | "rustc") {
        return None;
    }
    let set: Vec<String> = cmd
        .get_envs()
        .filter_map(|(name, value)| {
            Some(format!(
                "{}={}",
                name.to_string_lossy(),
                value?.to_string_lossy()
            ))
        })
        .collect();
    let set = if set.is_empty() {
        String::new()
    } else {
        format!(" [{}]", set.join(" "))
    };
    Some(format!(
        "== cargo: {:.1} s: {}{set}",
        took.as_secs_f64(),
        words.join(" ")
    ))
}

fn run_cmd(cmd: &mut Command) -> Result<(), String> {
    let began = std::time::Instant::now();
    // A job that keeps its output (out.rs) keeps the command's too.
    let status = if out::capturing() {
        let output = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
        out::write(&String::from_utf8_lossy(&output.stdout), false);
        out::write(&String::from_utf8_lossy(&output.stderr), true);
        output.status
    } else {
        cmd.status().map_err(|e| format!("{cmd:?}: {e}"))?
    };
    if let Some(line) = cargo_build_line(cmd, began.elapsed()) {
        println!("{line}");
    }
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed: {status}"))
    }
}

fn run_until(
    cmd: Command,
    timeout: Duration,
    stop_marker: Option<&str>,
    elf: &Path,
) -> Result<qemu::Outcome, String> {
    let outcome = qemu::run_until(cmd, timeout, stop_marker)?;
    symbolize::backtrace(&outcome.lines, elf);
    Ok(outcome)
}

/// `run_until` for a probe that ends with init's end line and its own last line in no fixed
/// order (`qemu::run_until_all`): stops once all of `markers` have come.
fn run_until_all(
    cmd: Command,
    timeout: Duration,
    markers: &[&str],
    elf: &Path,
) -> Result<qemu::Outcome, String> {
    let outcome = qemu::run_until_all(cmd, timeout, markers)?;
    symbolize::backtrace(&outcome.lines, elf);
    Ok(outcome)
}

fn stdout_of(cmd: &mut Command) -> Result<String, String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

/// Path of an LLVM tool from the `llvm-tools` rustup component.
fn llvm_tool(name: &str) -> Result<PathBuf, String> {
    let sysroot = stdout_of(
        Command::new("rustc")
            .current_dir(root())
            .args(["--print", "sysroot"]),
    )?;
    let version = stdout_of(Command::new("rustc").current_dir(root()).arg("-vV"))?;
    let host = version
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .ok_or("`rustc -vV` has no host line")?;
    let path = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin")
        .join(name);
    if path.exists() {
        Ok(path)
    } else {
        Err(format!(
            "{} not found: run `rustup component add llvm-tools`",
            path.display()
        ))
    }
}

#[derive(Clone)]
struct Artifacts {
    elf: PathBuf,
    image: PathBuf,
    boot_image: PathBuf,
}

/// Held while cargo builds programs or a kernel and the result is copied
/// from the path every build of a package shares: another build in
/// between would leave its own file there.
static BUILD_LOCK: Mutex<()> = Mutex::new(());

/// Held while cargo builds a kernel variant with features: those builds share the
/// directory `kernel_variants_dir` and the path of the kernel in it. The programs
/// and the normal kernel build under `target_dir` and hold `BUILD_LOCK`, so a
/// variant never waits for them, nor they for it.
static VARIANT_LOCK: Mutex<()> = Mutex::new(());

/// The directory of the kernel variants with features: cargo locks a target directory
/// for the whole of a build, and a build of a variant in `target_dir` made the
/// builds of programs wait for it.
fn kernel_variants_dir() -> PathBuf {
    target_dir().join("kernel-variants")
}

/// The kernel builds of this run of xtask, one per variant.
static BUILDS: Mutex<Vec<(Variant, Artifacts)>> = Mutex::new(Vec::new());
/// A boot image name with the programs it names: the name stands for its
/// programs, so a cache keyed on both never returns another list's image.
type BootImageKey = (&'static str, &'static [ImageProgram], Profile);
/// The boot images of this run of xtask, one per name and program list.
static BOOT_IMAGES: Mutex<Vec<(BootImageKey, PathBuf)>> = Mutex::new(Vec::new());

const GENERATION_BREAKS: &[(&str, &str, &str)] = &[
    ("proto-data", "break-cache-before-copy", "stale before copy"),
    ("proto-data", "break-cache-after-copy", "during copy"),
    ("datafs", "break-generation-write", "failed: write"),
    ("datafs", "break-generation-truncate", "failed: truncate"),
    ("datafs", "break-generation-open", "failed: open truncate"),
    ("datafs", "break-generation-move", "failed: rename over"),
    ("datafs", "break-generation-close", "failed: reuse"),
    (
        "datafs",
        "break-generation-tail",
        "failed: failed tail read",
    ),
    (
        "datafs",
        "break-generation-write-error",
        "failed: partial device write",
    ),
    (
        "datafs",
        "break-generation-truncate-error",
        "failed: late truncate opening=false",
    ),
    (
        "datafs",
        "break-generation-open-error",
        "failed: late truncate opening=true",
    ),
    ("posix-map", "break-cache-fill-stamp", "changed fill"),
    ("posix-map", "break-cache-fill-short", "short fill"),
    (
        "posix-map",
        "break-cache-fill-caller",
        "failed: caller changed the copy",
    ),
    ("posix-map", "break-cache-hit-stamp", "failed: write"),
    (
        "posix-map",
        "break-cache-snapshot-session",
        "snapshot session",
    ),
];

fn cache_generation_breaks() -> Result<(), String> {
    for package in ["datafs", "posix-map", "proto-data"] {
        let tests = |feature: Option<&str>| {
            let mut cmd = cargo();
            cmd.args(["test", "-p", package, "--lib"]);
            if let Some(name) = feature {
                cmd.args(["--features", name]);
            }
            cmd.args([
                "--",
                "generation_",
                "a_step_that_runs_out_of_room",
                "stale_or_dead_sessions",
            ]);
            cmd
        };
        run_cmd(&mut tests(None))?;
        for &(_, feature, marker) in GENERATION_BREAKS.iter().filter(|b| b.0 == package) {
            let output = tests(Some(feature)).output().map_err(|e| e.to_string())?;
            let log = String::from_utf8_lossy(&output.stdout);
            if output.status.success() || !log.contains("panicked at") || !log.contains(marker) {
                return Err(format!(
                    "{feature} missed {marker}: {log} {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            println!("{feature} caught: {marker}");
        }
    }
    Ok(())
}

/// `cargo xtask uart-breaks`: the host tests of the driver pass, and fail
/// under the feature `break-uart-poll`, which leaves a 16550 console with
/// no poll.
fn uart_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "uart", "--lib"]);
    run_cmd(&mut ok)?;
    caught::host_break(
        &["-p", "uart", "--lib", "--features", "break-uart-poll"],
        "view16550::tests::a_16550_console_is_polled",
        "assertion failed: polls(KIND_16550)",
    )?;
    println!("uart-breaks: break-uart-poll is caught by the host tests");
    Ok(())
}

/// `cargo xtask rp1-window-breaks`: the host tests of the RAM kept from the RP1's USB
/// controllers and of the shutting of the firmware's window (stafeto#1731) pass, and each planted
/// fault is caught by its test.
fn rp1_window_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args([
        "test",
        "--package",
        "kboot",
        "--package",
        "rp1",
        "--package",
        "gem",
        "--features",
        "gem/usb-window-check",
        "--lib",
    ]);
    run_cmd(&mut ok)?;
    let breaks = [
        (
            "kboot",
            "break-board-range-handed-out",
            "memmap::tests::the_range_of_the_usb_firmware_is_left_out_of_ram_around_it",
            "the range was handed out",
        ),
        (
            "rp1",
            "break-usb-window-left-open",
            "tests::the_firmwares_window_is_shut_before_anything_else_is_written",
            "the firmware's window stayed open",
        ),
        (
            "rp1",
            "break-usb-window-unchecked",
            "tests::a_window_outside_the_kept_range_is_shut_with_a_warning",
            "memory in use was taken for kept",
        ),
        (
            "rp1",
            "break-usb-readback-unchecked",
            "tests::a_window_that_still_reads_open_is_said",
            "the read back was not looked at",
        ),
        (
            "gem",
            "break-usb-window-unseen",
            "inbound::usb_window_tests::the_firmwares_window_is_seen_while_it_is_open",
            "the open window was not seen",
        ),
    ];
    for (package, feature, test, words) in breaks {
        caught::host_break(
            &["-p", package, "--lib", "--features", feature],
            test,
            words,
        )?;
        println!("rp1-window-breaks: {feature} is caught by {test}");
    }
    Ok(())
}

/// `cargo xtask its-slow`: the kernel tests under `-icount` on the machine
/// with an ITS whose commands run five segments of reads late: the tests
/// and the bounds (B_4 with the takes, the segment of a wait, the longest
/// stretch) hold, because a portion looks at the count once and queues its
/// object again. With the portion that waits in a loop (`break-its-loop`) the
/// run fails, and with the wait that ignores a pending interrupt
/// (`break-its-wait-no-poll`) the test of that wait fails.
fn its_slow() -> Result<(), String> {
    kernel_tests(&qemu::VIRT_ITS, Variant::TestIcountItsSlow)?;
    let why = caught::probe(
        kernel_tests(&qemu::VIRT_ITS, Variant::TestIcountItsLoop).map(drop),
        "the teardown that waits in one portion",
        "waits_for_the_its_are_one_segment_and_portions_do_not_wait",
    )?;
    println!("its-slow: the teardown that waits in one portion is caught: {why}");
    // The wait that does not end at a pending interrupt fails its own test.
    match kernel_tests(&qemu::VIRT_ITS, Variant::TestItsWaitNoPoll) {
        Err(why) if why.contains("its_wait_ends_at_a_pending_interrupt") => {
            println!("its-slow: the wait that ignores a pending interrupt is caught: {why}");
            Ok(())
        }
        Err(why) => Err(format!(
            "the wait that ignores a pending interrupt failed another way: {why}"
        )),
        Ok(_) => Err("the wait that ignores a pending interrupt passed the kernel tests".into()),
    }
}

/// `cargo xtask llq-kernel`: each break of the kernel decision llq,
/// 2026-12-18 fails the test that names it.
fn llq_kernel() -> Result<(), String> {
    for (variant, test) in [
        (
            Variant::TestWindowWcIgnored,
            "a_write_combined_window_maps_normal_nc_and_never_runs",
        ),
        (
            Variant::TestWindowWcConsole,
            "a_write_combined_window_over_the_console_is_refused",
        ),
        (
            Variant::TestDmaPinNoRef,
            "a_pinned_object_outlives_its_last_handle_and_mapping",
        ),
        (
            Variant::TestDmaPinWindow,
            "dma_pin_refuses_a_window_the_boot_image_a_second_pin_and_a_full_table",
        ),
        (
            Variant::TestDmaPinTwice,
            "dma_pin_refuses_a_window_the_boot_image_a_second_pin_and_a_full_table",
        ),
    ] {
        match kernel_tests(&qemu::VIRT_ITS, variant) {
            Err(why) if why.contains(test) => {
                println!("llq-kernel: the break is caught by {test}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    Ok(())
}

/// `cargo xtask quota-refund`: each break of the late refund is caught. With no
/// refund past the stage Quota the test that names it fails; with a second
/// one the parent's account runs below zero in
/// `parent_quota_stage_sees_children_done`, and the kernel stops at its own
/// check.
fn quota_refund() -> Result<(), String> {
    for (variant, caught) in [
        (
            Variant::TestRefundAfterQuota,
            "memory_freed_after_the_quota_stage_reaches_the_parent",
        ),
        (
            Variant::TestRefundTwice,
            "a refund of more than the quota holds",
        ),
    ] {
        match kernel_tests(&qemu::VIRT, variant) {
            Err(why) if why.contains(caught) => {
                println!("quota-refund: the break is caught: {caught}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({caught})")),
        }
    }
    Ok(())
}

/// `cargo xtask suspend-continuation`: with a suspension that forgets the
/// reference of a continuation whose portion runs, the kernel stops in the
/// portion, in the test that suspends the process at that point.
fn suspend_continuation() -> Result<(), String> {
    const CAUGHT: &str = "a continuation has no reference";
    match kernel_tests(&qemu::VIRT, Variant::TestSuspendContinuation) {
        Err(why) if why.contains(CAUGHT) => {
            println!("suspend-continuation: the break is caught: {CAUGHT}");
            Ok(())
        }
        Err(why) => Err(format!("the break failed another way: {why}")),
        Ok(_) => Err(format!("the break passed the kernel tests ({CAUGHT})")),
    }
}

/// `cargo xtask shell-level`: with the shell of an ended process queued at the
/// level of its last reference alone, the test of the shell's level fails.
fn shell_level() -> Result<(), String> {
    const CAUGHT: &str = "a_shell_is_queued_no_lower_than_the_teardown";
    match kernel_tests(&qemu::VIRT, Variant::TestShellLevel) {
        Err(why) if why.contains(CAUGHT) => {
            println!("shell-level: the break is caught: {CAUGHT}");
            Ok(())
        }
        Err(why) => Err(format!("the break failed another way: {why}")),
        Ok(_) => Err(format!("the break passed the kernel tests ({CAUGHT})")),
    }
}

/// `cargo xtask sctlr-cpus`: the kernel tests on four CPUs, where each CPU's SCTLR_EL1 is the
/// value for programs at EL0; with a CPU that keeps the one of head.S the test that compares
/// them fails (stafeto#1533).
fn sctlr_cpus() -> Result<(), String> {
    const CAUGHT: &str = "system_registers_open_el0";
    qemu::on_cpus(SMP_CPUS, || kernel_tests(&qemu::VIRT, Variant::Test))?;
    match qemu::on_cpus(SMP_CPUS, || {
        kernel_tests(&qemu::VIRT, Variant::TestSecondarySctlr)
    }) {
        Err(why) if why.contains(CAUGHT) => {
            println!("sctlr-cpus: the break is caught: {CAUGHT}");
            Ok(())
        }
        Err(why) => Err(format!("the break failed another way: {why}")),
        Ok(_) => Err(format!("the break passed the kernel tests ({CAUGHT})")),
    }
}

/// `cargo xtask lazy-kernel`: each break of the kernel decision lazy,
/// 2026-12-21 fails the test that names it.
/// Whether the failure of the kernel tests `why` names `test` with one of `words` as its
/// message (#1255: a break is caught by its own check).
fn lazy_caught(why: &str, test: &str, words: &[&str]) -> bool {
    words
        .iter()
        .any(|words| why.contains(&format!("(\"{test}\", \"{words}")))
}

/// Whether `why` is the verdict on a build with the EL0 tests alone in which every one of them
/// passed: the verdict then misses the last test of the other image.
fn every_el0_test_passed(why: &str) -> bool {
    why.starts_with(&format!("{CALLS_LAST_TEST} did not pass"))
}

fn lazy_kernel() -> Result<(), String> {
    for (variant, test, words) in [
        (
            Variant::TestLazyRights,
            "a_lazy_object_stays_with_its_payer_and_never_runs",
            "a system call returned other registers",
        ),
        (
            Variant::TestLazyForeignMap,
            "a_lazy_object_stays_with_its_payer_and_never_runs",
            "a system call returned other registers",
        ),
        (
            Variant::TestLazyNoAccess,
            "protect_and_unmap_skip_the_lazy_pages_that_have_no_frame",
            "a touch resolved in a mapping with no access",
        ),
        (
            Variant::TestProtectAbandonNew,
            "an_abandoned_protect_of_a_lazy_mapping_puts_back_the_recorded_access",
            "an abandoned mem_protect left the new access",
        ),
    ] {
        match kernel_tests(&qemu::VIRT, variant) {
            Err(why) if lazy_caught(&why, test, &[words]) => {
                println!("lazy-kernel: the break is caught by {test}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    // The races of touches from two CPUs run in the EL0 half, on two CPUs. Each row names the
    // test that meets its break whatever the timing of the two CPUs, but for the stale access:
    // there a touch has to fall between the portions of a mem_protect.
    for (variant, test, words) in [
        // The bytes a page had: the allocator hands out the frames the test dirtied.
        (
            Variant::TestLazyNoZero,
            "lazy_touches_of_one_page_from_two_cpus_charge_it_once",
            &["a thread of the race failed"][..],
        ),
        // Both CPUs of the pair call the touch of the page, the second on a mapped page.
        (
            Variant::TestLazyChargeTwice,
            "lazy_pair_touch_of_one_page_from_two_cpus_in_both_orders",
            &["the quota paid other than the same steps one after the other"],
        ),
        // Every mapping the unmaps leave begins past page 0 of the object.
        (
            Variant::TestLazyOffset,
            "lazy_touches_race_mem_unmap_on_another_cpu",
            &["a page has a frame it should not have"],
        ),
        // On chance: a touch has to fall between two portions of a mem_protect, while the
        // entry is still protecting. 2 boots of 60 on a Mac with other guests passed every
        // test, so this row has up to three boots.
        (
            Variant::TestLazyStaleAccess,
            "lazy_touches_race_mem_protect_on_another_cpu",
            &["a page of a protected range allows a store"],
        ),
        // No touch is refused. A call of the unmapper fails over a page a touch mapped, or the
        // test finds that no touch met a busy mapping.
        (
            Variant::TestLazyNoBusy,
            "lazy_touches_race_mem_unmap_cycles_on_another_cpu",
            &["a thread of the race failed", "no touch met a mapping busy"],
        ),
        // The touch of page 40 waits for the end of the process.
        (
            Variant::TestLazyNoAlive,
            "lazy_touches_race_the_exit_of_the_process_after_a_long_delay",
            &["no touch met the ended process"],
        ),
        (
            Variant::TestLazyPairTaken,
            "lazy_pair_touch_of_one_page_from_two_cpus_in_both_orders",
            &["a touch of a page the other CPU touched was refused"],
        ),
        (
            Variant::TestLazyUnmapKeeps,
            "lazy_pair_touch_races_mem_unmap_of_the_same_page",
            &["a page of a range that was unmapped has a descriptor"],
        ),
        (
            Variant::TestLazyFailRefund,
            "lazy_pair_failed_map_page_after_place_races_a_touch_of_the_same_page",
            &["a touch resolved where the table did not fit"],
        ),
    ] {
        let boots = if matches!(variant, Variant::TestLazyStaleAccess) {
            3
        } else {
            1
        };
        for boot in 1..=boots {
            match qemu::on_cpus(2, || kernel_tests(&qemu::VIRT, variant)) {
                Err(why) if lazy_caught(&why, test, words) => {
                    println!("lazy-kernel: the break is caught by {test} (boot {boot} of {boots})");
                    break;
                }
                Err(why) if every_el0_test_passed(&why) && boot < boots => {
                    println!(
                        "lazy-kernel: every test passed with the break of {test} \
                         (boot {boot} of {boots}), one more boot"
                    );
                }
                Err(why) if every_el0_test_passed(&why) => {
                    return Err(format!("the break passed the kernel tests ({test})"));
                }
                Err(why) => return Err(format!("the break failed another way: {why}")),
                Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
            }
        }
    }
    // A touch that meets the ended process and takes the path of a fault of the
    // program stops the kernel: the test programs ask for no fault there.
    let test = "lazy_touches_race_the_exit_of_the_process_at_once";
    let why = caught::probe(
        qemu::on_cpus(2, || {
            kernel_tests(&qemu::VIRT, Variant::TestLazyEndedFault).map(drop)
        }),
        "the touch of an ended process that faults",
        "unexpected exception EL0 sync: data abort from EL0",
    )?;
    println!("lazy-kernel: the break is caught in {test}: {why}");
    Ok(())
}

/// `cargo xtask map-hold`: the breaks of the hold of OBJ in mem_map (#753). The look at the
/// buffers of many threads in the section that makes the entry fails the test that counts the
/// sections of the call, and the look left out makes a map over the page of a buffer, on which the
/// kernel stops inside that test; 16 pages of a lazy object a portion push the longest
/// hold of the icount run past OBJ_HOLD_MAX (the row `map_lazy_present`).
fn map_hold() -> Result<(), String> {
    let test = "map_looks_at_many_buffers_in_a_section_of_its_own";
    match kernel_tests(&qemu::VIRT, Variant::TestMapOneSection) {
        Err(why) if why.contains(test) => {
            println!("map-hold: the break is caught by {test}");
        }
        Err(why) => return Err(format!("the break failed another way: {why}")),
        Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
    }
    // A map that skips the look maps over the page of a buffer, which the table walk stops the
    // kernel on, inside the same test.
    match kernel_tests(&qemu::VIRT, Variant::TestMapLateBuffers) {
        Err(why) if why.contains(test) || why.contains("mm/aspace.rs") => {
            println!("map-hold: the break is caught in {test}: {why}");
        }
        Err(why) => return Err(format!("the break failed another way: {why}")),
        Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
    }
    match kernel_tests(&qemu::VIRT, Variant::TestIcountMapLazyPortion) {
        Err(why) if why.contains("MemMap=") && why.contains("past OBJ_HOLD_MAX") => {
            println!("map-hold: the break is caught by the longest hold: {why}");
            Ok(())
        }
        Err(why) => Err(format!("the break failed another way: {why}")),
        Ok(_) => Err("the break passed the kernel tests".into()),
    }
}

/// `cargo xtask its-mapped`: the check of the mapping of an event that reads
/// GITS_CREADR on every call fails the test that counts the reads, and the
/// one that takes the commands sent for commands run fails the test that
/// waits for the count (kernel decision irq-ack, 2026-12-18).
fn its_mapped() -> Result<(), String> {
    for (variant, test) in [
        (
            Variant::TestItsMappedReads,
            "irq_ack_of_a_mapped_event_reads_no_register",
        ),
        (
            Variant::TestItsMappedTrustsSent,
            "its_mapped_waits_for_the_count_run",
        ),
    ] {
        match kernel_tests(&qemu::VIRT_ITS, variant) {
            Err(why) if why.contains(test) => {
                println!("its-mapped: the break is caught by {test}");
            }
            Err(why) => return Err(format!("the break failed another way: {why}")),
            Ok(_) => return Err(format!("the break passed the kernel tests ({test})")),
        }
    }
    Ok(())
}

/// `cargo xtask console-strip-break`: the init tests on a kernel that writes
/// the headers of the pieces of long lines to its port
/// (`keep-pieces`) fail on the check of the wire (`log_markers`).
fn console_strip_break() -> Result<(), String> {
    match init_tests_in(Variant::KeepPieces, &qemu::VIRT, false, 1) {
        Err(e) if e.contains("tagged pieces") => {
            println!("console-strip-break: the headers on the port are caught ({e})");
            Ok(())
        }
        Err(e) => Err(format!("the break failed another way: {e}")),
        Ok(_) => Err("the break (headers on the port) passed the init tests".into()),
    }
}

/// The kernel test of the boot seed (spec 13.3).
const SEED_TEST: &str = "boot_seed_is_taken_and_cleared_in_the_tree";
/// The kernel test of the identity seed.
const IDENTITY_TEST: &str = "identity_seed_is_taken_and_cleared_in_the_tree";
/// The test init's test of the copy of the device tree.
const TREE_COPY_TEST: &str = "init_device_tree_is_a_read_only_copy_with_no_seed";

/// `cargo xtask seed-breaks`: the kernel tests of the first image with the
/// boot seed left in the device tree (`break-seed-wipe`) fail the test of
/// the wipe and no other; the same test passes in every other run of the
/// kernel tests. Then the breaks of the page of the entropy service.
fn seed_breaks() -> Result<(), String> {
    let a = build(Variant::SeedNoWipe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == SEED_TEST => {
            println!("seed-breaks: the seed left in the tree is caught ({why})");
        }
        [] => return Err("the break (no wipe) passed the kernel tests".into()),
        other => return Err(format!("the break failed other tests: {other:?}")),
    }
    // The identity seed left in the tree.
    let a = build(Variant::IdentityNoWipe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == IDENTITY_TEST => {
            println!("seed-breaks: the identity seed left in the tree is caught ({why})");
        }
        [] => return Err("the break (no identity wipe) passed the kernel tests".into()),
        other => return Err(format!("the break failed other tests: {other:?}")),
    }
    // The device tree copied for init before the seeds left it.
    let a = build(Variant::TreeCopyEarly)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match r.failed.as_slice() {
        [(name, why)] if name == TREE_COPY_TEST => {
            println!("seed-breaks: the tree copied before the wipe is caught ({why})");
        }
        [] => return Err("the break (early copy) passed the init tests".into()),
        other => return Err(format!("the break failed other tests: {other:?}")),
    }
    // The loader's heap holds no byte of the seed (a heap that never frees,
    // scanned after the loader's steps); the tree built with the seed itself
    // leaves copies in it.
    let mut heap = cargo();
    heap.args(["test", "--package", "firmware-tree", "--test", "seed_heap"]);
    run_cmd(&mut heap)?;
    caught::host_break(
        &[
            "-p",
            "firmware-tree",
            "--test",
            "seed_heap",
            "--features",
            "break-seed-in-heap",
        ],
        "the_heap_holds_no_byte_of_the_seed_after_the_loaders_steps",
        "a copy of the seed stays in the heap",
    )?;
    println!("seed-breaks: break-seed-in-heap is caught");
    caught::host_break(
        &[
            "-p",
            "firmware-tree",
            "--test",
            "seed_heap",
            "--features",
            "break-identity-in-heap",
        ],
        "the_heap_holds_no_byte_of_the_identity_seed_after_the_loaders_steps",
        "a copy of the identity seed stays in the heap",
    )?;
    println!("seed-breaks: break-identity-in-heap is caught");
    // The page of the entropy service: the host tests pass, and each break
    // fails them.
    let mut ok = cargo();
    ok.args(["test", "--package", "entropy", "--lib"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in [
        (
            "break-page-wipe",
            "tests::the_page_gives_the_seed_once_and_keeps_a_key_for_the_next_instance",
            "the page keeps the seed",
        ),
        (
            "break-page-keep",
            "tests::the_page_gives_the_seed_once_and_keeps_a_key_for_the_next_instance",
            "assertion `left == right` failed",
        ),
        (
            "break-seed-constant",
            "tests::a_boot_seed_that_is_short_long_or_constant_seeds_nothing",
            "assertion failed: !s.seed_from(&bytes)",
        ),
    ] {
        let args = ["-p", "entropy", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("seed-breaks: {feature} is caught");
    }
    Ok(())
}

/// `cargo xtask its-breaks`: the host tests of the ITS counter and of the
/// portions of teardown pass, and each deliberate break of kcore fails them.
fn its_breaks() -> Result<(), String> {
    let mut ok = cargo();
    ok.args(["test", "--package", "kcore", "--lib", "its::"]);
    run_cmd(&mut ok)?;
    for (feature, test, words) in [
        (
            "break-its-counter-32",
            "its::tests::a_target_is_reached_at_any_distance",
            "assertion failed: reached(big + 4, creadr_of(big), big)",
        ),
        (
            "break-its-ring-position",
            "its::tests::a_ring_wide_gap_between_the_target_and_the_reader_is_still_ahead",
            "assertion failed: reached(sent, creadr_of(sent - 3), sent - 100)",
        ),
        (
            "break-its-keep",
            "its::tests::room_keeps_the_slots_of_a_section",
            "assertion failed: !room(0, 0, 127 - QUEUE_KEEP + 1, QUEUE_KEEP)",
        ),
        (
            "break-its-step-resend",
            "its::tests::a_wait_with_no_room_asks_again_and_sends_nothing",
            "assertion `left == right` failed",
        ),
        (
            "break-its-step-early",
            "its::tests::a_wait_with_no_room_asks_again_and_sends_nothing",
            "assertion `left == right` failed",
        ),
        (
            "break-its-stall-clock",
            "its::tests::the_stall_clock_counts_the_its_not_the_portion",
            "assertion failed: !stalled(5000, 4990, 10, limit)",
        ),
        (
            "break-its-align-4k",
            "its::tests::the_queue_and_the_property_table_lie_where_a_64k_reader_looks",
            "commands are read elsewhere",
        ),
        (
            "break-its-readback-mask",
            "its::tests::a_baser_that_drops_bits_15_to_12_of_a_64k_table_reads_back_wrong",
            "assertion failed: verify(\"GITS_BASER0\", wrote, read",
        ),
        (
            "break-its-print-pa",
            "its::tests::the_tables_line_shows_physical_addresses",
            "assertion `left == right` failed",
        ),
        (
            "break-its-rwp-ignore",
            "its::tests::a_register_write_still_pending_leaves_the_its_off",
            "the tables would be written with RWP set",
        ),
    ] {
        let args = ["-p", "kcore", "--lib", "--features", feature];
        caught::host_break(&args, test, words)?;
        println!("its-breaks: {feature} is caught");
    }
    Ok(())
}

/// What the self-test of the ITS prints, on `cpus` CPUs, with the feature
/// `its-int`: the device line, one line for each CPU's event, and no
/// `its off`.
fn its_int_lines(lines: &[String], cpus: usize) -> Result<(), String> {
    let has = |p: &str| lines.iter().any(|l| l.starts_with(p));
    if !has("its-int: device ") {
        return Err("the self-test of the ITS did not start".into());
    }
    for e in 0..cpus {
        let lpi = 8192 + e;
        if !has(&format!("its self-test: LPI {lpi} reached CPU {e} after ")) {
            return Err(format!("the LPI of event {e} did not reach CPU {e}"));
        }
    }
    if has("its off") {
        return Err("the self-test of the ITS turned the ITS off".into());
    }
    Ok(())
}

/// `cargo xtask its-int`: the kernel with the self-test of the ITS on four
/// CPUs of the machine with an ITS; each CPU receives the LPI of its own
/// event. The kernel with every event on CPU 0's collection reports the
/// failure.
fn its_int() -> Result<(), String> {
    let machine = &qemu::VIRT_ITS;
    for (variant, broken) in [(Variant::ItsInt, false), (Variant::ItsIntBreak, true)] {
        let a = build(variant)?;
        let mut cmd = qemu::command(machine, &a.image, Some(&a.boot_image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, Some("boot complete"), &a.elf)?;
        qemu::expect_stopped_on(&o, "boot complete")?;
        let result = its_int_lines(&o.lines, SMP_CPUS);
        if !broken {
            its_boot_lines(&o.lines, SMP_CPUS)?;
            its_cpu_lines(&o.lines, SMP_CPUS)?;
        }
        match (broken, result) {
            (false, Ok(())) => {
                for l in o.lines.iter().filter(|l| l.starts_with("its")) {
                    println!("{l}");
                }
            }
            (false, Err(e)) => return Err(e),
            (true, Ok(())) => {
                return Err("the break (every event on CPU 0) passed the self-test".into());
            }
            (true, Err(_)) => {
                if !o
                    .lines
                    .iter()
                    .any(|l| l == "its off: LPI 8193 did not reach CPU 1")
                {
                    return Err("the break did not make the self-test say `its off`".into());
                }
                println!("its-int: the break (every event on CPU 0) is reported");
            }
        }
    }
    Ok(())
}

/// A hexadecimal value after `key` in `line`.
fn hex_after(line: &str, key: &str) -> Option<u64> {
    let rest = line.split(key).nth(1)?.trim_start();
    let word = rest.split_whitespace().next()?;
    u64::from_str_radix(word.strip_prefix("0x")?, 16).ok()
}

/// The lines every boot of a kernel with an ITS prints (decision 2026-11-13,
/// task 1): the tables on 64 KiB, the read-back of the registers, one
/// self-test line for each CPU that says the LPI arrived.
fn its_boot_lines(lines: &[String], cpus: usize) -> Result<(), String> {
    let find = |p: &str| lines.iter().find(|l| l.starts_with(p));
    let tables = find("its tables ").ok_or("no line `its tables`")?;
    for key in ["queue ", "prop ", "pend0 ", "dt ", "ct "] {
        let pa = hex_after(tables, key).ok_or(format!("no {key}address in `{tables}`"))?;
        if matches!(key, "queue " | "prop " | "pend0 ") && pa % 0x1_0000 != 0 {
            return Err(format!("{key}table at {pa:#x} is not on 64 KiB"));
        }
    }
    for p in ["its cbaser wrote ", "its baser0 type ", "its typer "] {
        if find(p).is_none() {
            return Err(format!("no line `{p}`"));
        }
    }
    for cpu in 0..cpus {
        let p = format!("its self-test: LPI {} reached CPU {cpu} after ", 8192 + cpu);
        if find(&p).is_none() {
            return Err(format!("no line `{p}`"));
        }
    }
    Ok(())
}

/// The lines of the per-CPU record, which only a kernel with the feature
/// `its-int` keeps: the registers at entry and after the setup of each CPU.
fn its_cpu_lines(lines: &[String], cpus: usize) -> Result<(), String> {
    for cpu in 0..cpus {
        for p in [
            format!("gicr cpu {cpu} entry ctlr "),
            format!("gicr cpu {cpu} set propbaser "),
        ] {
            if !lines.iter().any(|l| l.starts_with(&p)) {
                return Err(format!("no line `{p}`"));
            }
        }
    }
    Ok(())
}

/// `cargo xtask its-drop`: the self-test of every boot. With events that
/// cannot arrive (`its-int-drop`) the kernel says `its off: LPI 8192 did not
/// reach CPU 0`, turns MSI off and boots on; with the break that ignores the
/// result (`break-its-selftest-ignore`) MSI stays on and the run fails. With
/// LPIs that each CPU takes 200 ms late (`its-int-late`) MSI stays on.
fn its_drop() -> Result<(), String> {
    let machine = &qemu::VIRT_ITS;
    for (variant, broken) in [(Variant::ItsDrop, false), (Variant::ItsDropIgnore, true)] {
        let a = build(variant)?;
        let mut cmd = qemu::command(machine, &a.image, Some(&a.boot_image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, Some("boot complete"), &a.elf)?;
        qemu::expect_stopped_on(&o, "boot complete")?;
        let has = |p: &str| o.lines.iter().any(|l| l.starts_with(p));
        let verdict = if has("its off: LPI 8192 did not reach CPU 0") {
            Ok(())
        } else {
            Err("no line `its off: LPI 8192 did not reach CPU 0`".to_owned())
        };
        match (broken, verdict) {
            (false, Ok(())) => {
                println!("its-drop: a lost LPI turns MSI off and the kernel boots on")
            }
            (false, Err(e)) => return Err(e),
            (true, Ok(())) => return Err("the break (result ignored) passed".into()),
            (true, Err(_)) => println!("its-drop: the break that ignores the result is caught"),
        }
    }
    let a = build(Variant::ItsLate)?;
    let mut cmd = qemu::command(machine, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some("boot complete"), &a.elf)?;
    qemu::expect_stopped_on(&o, "boot complete")?;
    its_int_lines(&o.lines, SMP_CPUS)?;
    println!("its-drop: LPIs that come 200 ms late leave MSI on");
    Ok(())
}

/// `cargo xtask its-lpis`: every redistributor comes with EnableLPIs set and
/// tables of its own (`its-lpis-preset`); the kernel clears the bit, sets its
/// own tables and the self-test passes. With the break that leaves the bit
/// (`break-its-keep-firmware-lpis`) the LPI cannot arrive.
fn its_lpis() -> Result<(), String> {
    let machine = &qemu::VIRT_ITS;
    for (variant, broken) in [(Variant::ItsPreset, false), (Variant::ItsPresetBreak, true)] {
        let a = build(variant)?;
        let mut cmd = qemu::command(machine, &a.image, Some(&a.boot_image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, Some("boot complete"), &a.elf)?;
        qemu::expect_stopped_on(&o, "boot complete")?;
        let entry = o
            .lines
            .iter()
            .filter(|l| l.starts_with("gicr cpu ") && l.contains(" entry "))
            .filter(|l| hex_after(l, " ctlr ").is_some_and(|c| c & 1 != 0))
            .count();
        if entry != SMP_CPUS {
            return Err(format!(
                "the preset reached {entry} of {SMP_CPUS} CPUs (EnableLPIs at entry)"
            ));
        }
        // The kernel says on each CPU whether it cleared the bit. QEMU takes
        // writes of the tables with EnableLPIs set, so the LPIs arrive with the
        // break as well, and this line tells the two apart.
        let cleared = o
            .lines
            .iter()
            .filter(|l| {
                l.starts_with("gicr cpu ") && l.contains(" set ") && l.contains(" cleared 0x1 ")
            })
            .count();
        let verdict = if cleared == SMP_CPUS {
            its_boot_lines(&o.lines, SMP_CPUS).and_then(|()| its_cpu_lines(&o.lines, SMP_CPUS))
        } else {
            Err(format!(
                "EnableLPIs was cleared on {cleared} of {SMP_CPUS} CPUs"
            ))
        };
        match (broken, verdict) {
            (false, Ok(())) => {
                println!("its-lpis: EnableLPIs of the firmware is cleared and the LPIs arrive")
            }
            (false, Err(e)) => return Err(e),
            (true, Ok(())) => return Err("the break (bit kept) passed".into()),
            (true, verdict) => {
                caught::probe(
                    verdict,
                    "the break that keeps the bit",
                    "EnableLPIs was cleared on 0 of",
                )?;
                println!("its-lpis: the break that keeps the bit is caught");
            }
        }
    }
    Ok(())
}

fn build(variant: Variant) -> Result<Artifacts, String> {
    // STAFETO_ITS_PROBE=1 runs the probes of the ITS (`net-probe ITS`,
    // `net-curl ITS`) on the kernel with the 64 KiB ladder and the tables
    // treated as non-shareable (Variant::ItsProbe).
    let its = std::env::var_os("STAFETO_ITS_PROBE").is_some();
    let variant = match variant {
        Variant::Normal if its => Variant::ItsProbe,
        Variant::KeepPieces if its => Variant::ItsProbeKeepPieces,
        other => other,
    };
    // STAFETO_LPI_BATCH_ONE takes the plain kernel of an image to the one of the measurement.
    let variant = match (variant, low_lpi::window()?) {
        (Variant::Normal, Some(250)) => Variant::LpiBatchOne,
        (Variant::Normal, Some(_)) => Variant::LpiBatchOneWide,
        (other, _) => other,
    };
    once(&BUILDS, variant, || build_kernel(variant))
}

/// The programs that print the console of an image: the driver of the UART and the driver of
/// the virtio console. An image with one of them has the console service, which assembles the
/// pieces of a long line.
const CONSOLE_SERVICES: [&str; 2] = ["uart", "virtio-console"];

/// Whether `programs` start a console service.
fn has_console_service(programs: &[ImageProgram]) -> bool {
    programs
        .iter()
        .any(|program| CONSOLE_SERVICES.contains(&program.0))
}

/// The variant of the kernel that a probe image built from `programs` runs on: the plain
/// kernel when the image has a console service, and the kernel that keeps the headers of line
/// pieces (`Variant::KeepPieces`) when it has none, so that `Untag` puts a line back whole
/// when another writer's record lands between its pieces (#702, #711).
fn probe_variant(programs: &[ImageProgram]) -> Variant {
    if aws_otel::requested() && programs.iter().any(|p| p.0 == "traced") {
        Variant::Stamps
    } else if has_console_service(programs) {
        Variant::Normal
    } else {
        Variant::KeepPieces
    }
}

/// The kernel of a probe image built from `programs`. Every probe that runs on the plain
/// kernel builds it through this function (the host test `probes_build_their_kernel_through_probe_kernel`).
fn probe_kernel(programs: &[ImageProgram]) -> Result<Artifacts, String> {
    build(probe_variant(programs))
}

/// The cargo command that builds the kernel of `variant`, without its target directory.
fn kernel_cargo(variant: Variant) -> Command {
    let mut cmd = cargo();
    cmd.args([
        "build",
        "--package",
        "kernel",
        "--release",
        "--target",
        KERNEL_TARGET,
    ]);
    // Diagnosis of the teardown of a process: lines when its last references go.
    let traced = std::env::var_os("STAFETO_TEARDOWN_TRACE").is_some();
    if traced {
        println!(
            "xtask: STAFETO_TEARDOWN_TRACE is set: the kernel is built with the feature teardown-trace"
        );
    }
    match (variant.feature(), traced) {
        (Some(feature), true) => cmd.args(["--features", &format!("{feature},teardown-trace")]),
        (Some(feature), false) => cmd.args(["--features", feature]),
        (None, true) => cmd.args(["--features", "teardown-trace"]),
        (None, false) => &mut cmd,
    };
    if matches!(variant, Variant::TestDetail | Variant::TestDetailEl0)
        && let Some(feature) = DETAIL_BREAK.get()
    {
        cmd.args(["--features", feature]);
    }
    if variant == Variant::Pi5Marks {
        cmd.env("STAFETO_EARLY_PL011", pi5::CONSOLE_PA);
    }
    cmd
}

/// The kernels that the group `build` makes: each has a target directory of its own, so that
/// their builds run side by side.
fn built_kernels() -> [Variant; 6] {
    [
        Variant::Normal,
        Variant::KeepPieces,
        Variant::Test,
        Variant::TestEl0,
        Variant::TestIcount,
        Variant::TestIcountEl0,
    ]
}

/// Where cargo builds the kernel of a variant with features: a directory of its own for those
/// of `built_kernels`, one for all the others.
fn variant_build_dir(variant: Variant) -> PathBuf {
    if built_kernels().contains(&variant) {
        kernel_variants_dir().join(variant.stem())
    } else {
        kernel_variants_dir()
    }
}

/// `built_kernels`: the cargo builds side by side, then the images one after another, whose
/// cargo step finds its work done.
fn build_kernels() -> Result<(), String> {
    let builds = built_kernels()
        .map(|variant| {
            jobs::job(&format!("cargo of {}", variant.stem()), move || {
                let mut cmd = kernel_cargo(variant);
                if variant.feature().is_some() {
                    cmd.arg("--target-dir").arg(variant_build_dir(variant));
                }
                run_cmd(&mut cmd)
            })
        })
        .into();
    jobs::run_all(builds, built_kernels().len())?;
    for variant in built_kernels() {
        build(variant)?;
    }
    Ok(())
}

fn build_kernel(variant: Variant) -> Result<Artifacts, String> {
    let mut cmd = kernel_cargo(variant);
    let traced = std::env::var_os("STAFETO_TEARDOWN_TRACE").is_some();
    let target = target_dir();
    // Every variant writes the same cargo output path; a copy next to each image
    // keeps the symbols that match it.
    let elf = target.join(format!("{}.elf", variant.stem()));
    let image = target.join(format!("{}.img", variant.stem()));
    // The normal kernel builds in `target_dir` (other checks read its path there);
    // the variants with features build apart from it.
    let (build_dir, lock) = if variant.feature().is_some() || traced {
        (variant_build_dir(variant), &VARIANT_LOCK)
    } else {
        (target.clone(), &BUILD_LOCK)
    };
    if build_dir != target {
        cmd.arg("--target-dir").arg(&build_dir);
    }
    {
        let _building = lock.lock().unwrap_or_else(PoisonError::into_inner);
        run_cmd(&mut cmd)?;
        let built = cargo_output(&build_dir, KERNEL_TARGET, Profile::Release, "kernel");
        copy_whole(&built, &elf)?;
    }
    disasm::erratum_835769(&elf, &llvm_tool("llvm-objdump")?)?;
    disasm::erratum_843419(&elf)?;
    if variant == Variant::Test {
        disasm::kernel_marker(&elf, &llvm_tool("llvm-objdump")?)?;
    }
    run_cmd(
        Command::new(llvm_tool("llvm-objcopy")?)
            .args(["-O", "binary"])
            .arg(&elf)
            .arg(&image),
    )?;
    let bytes = std::fs::read(&image).map_err(|e| format!("{}: {e}", image.display()))?;
    image::check_header(&bytes)?;
    let boot_image = build_boot_image("boot.img", &BOOT_PROGRAMS, BOOT_PROFILE)?;
    println!("kernel image {} ({} bytes)", image.display(), bytes.len());
    image::report(variant.stem(), bytes.len() as u64, &elf, !traced)?;
    Ok(Artifacts {
        elf,
        image,
        boot_image,
    })
}

/// Builds `programs` for EL0 with `profile` and their features and, under
/// target_dir, a boot image `name` whose files they are, in their order,
/// each with its name and the stack size its header asks for (spec 3.3,
/// 13.1); once in a run of xtask for this `(name, programs, profile)`. The
/// ELF file of each program is copied under target_dir right after the
/// build (`image_elf`): cargo writes the builds of one package with other
/// features to one path, and the checks of the ELF files take the copies. The
/// job's own copies of the ELF files of the image sit beside the image that
/// is returned (`private_elf`).
fn build_boot_image(
    name: &'static str,
    programs: &'static [ImageProgram],
    profile: Profile,
) -> Result<PathBuf, String> {
    if qemu::needs_large_buffers() {
        // The image of a screen above 1 MiB has the init with the large buffers of the display
        // driver, under a name of its own (`large_image`), so that the images of the other
        // screens of the same process (the jobs of ci run on threads) stay as they are.
        let (name, programs) = large_image(name, programs);
        return once(&BOOT_IMAGES, (name, programs, profile), || {
            cached_write(|| write_boot_image(name, programs, profile))
        });
    }
    once(&BOOT_IMAGES, (name, programs, profile), || {
        cached_write(|| write_boot_image(name, programs, profile))
    })
}

/// The name and the programs of the image `name` with the init of the feature `screen-large`:
/// the name has `-large` before `.img` (`rootfs::twin` takes it off to find the files), the
/// init's features have `screen-large` as well. Made once for a name and kept.
fn large_image(
    name: &'static str,
    programs: &'static [ImageProgram],
) -> (&'static str, &'static [ImageProgram]) {
    type Large = (&'static str, &'static [ImageProgram]);
    static MADE: Mutex<Vec<(&'static str, Large)>> = Mutex::new(Vec::new());
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, found)) = made.iter().find(|(n, _)| *n == name) {
        return *found;
    }
    let renamed: &'static str = Box::leak(rootfs::large_name(name).into_boxed_str());
    let list: Vec<ImageProgram> = programs
        .iter()
        .map(|&(file, package, stack, features)| {
            if package == "init" {
                let mut with = features.to_vec();
                with.push("screen-large");
                (file, package, stack, &*Box::leak(with.into_boxed_slice()))
            } else {
                (file, package, stack, features)
            }
        })
        .collect();
    let list: &'static [ImageProgram] = Box::leak(list.into_boxed_slice());
    made.push((name, (renamed, list)));
    (renamed, list)
}

/// The packages that run on relibc, from how they link: those that depend on
/// `posix-crt`, directly or through another package (cargo's own tree of the
/// dependencies, for every target), and those whose build script names relibc.
/// Their start takes the stack canary from AT_RANDOM, or from a blocking
/// `getrandom`, and ends the program with abort when it has neither.
fn relibc_packages(root: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let ask = || {
        std::process::Command::new(&cargo)
            .args(["tree", "--invert", "posix-crt", "--workspace"])
            .args(["--edges", "normal", "--target", "all", "--offline"])
            .args(["--prefix", "depth"])
            .current_dir(root)
            .output()
            .map_err(|e| format!("cargo tree: {e}"))
    };
    let mut tree = ask()?;
    if !tree.status.success() {
        // The tree of every target names packages no build here has needed, so a registry with
        // nothing cached lacks them: the locked packages are fetched once.
        let mut fetch = std::process::Command::new(&cargo);
        run_cmd(fetch.args(["fetch", "--locked"]).current_dir(root))?;
        tree = ask()?;
    }
    if !tree.status.success() {
        return Err(format!(
            "cargo tree failed, the packages on relibc are unknown: {}",
            String::from_utf8_lossy(&tree.stderr)
        ));
    }
    {
        // "<depth><name> v<version> (<path>)": the workspace's own packages
        // carry a path, and the root of the tree (depth 0) is posix-crt.
        for line in String::from_utf8_lossy(&tree.stdout).lines() {
            let rest = line.trim_start_matches(|c: char| c.is_ascii_digit());
            if line.starts_with('0') {
                continue;
            }
            if let (Some(name), true) = (rest.split(' ').next(), rest.contains(" (/")) {
                names.push(name.to_string());
            }
        }
    }
    // A build script that builds against relibc, in any package.
    for group in ["tests", "apps", "services", "lib"] {
        let Ok(entries) = std::fs::read_dir(root.join(group)) else {
            continue;
        };
        for entry in entries.flatten() {
            let build = std::fs::read_to_string(entry.path().join("build.rs")).unwrap_or_default();
            if !build.contains("relibc") {
                continue;
            }
            let manifest =
                std::fs::read_to_string(entry.path().join("Cargo.toml")).unwrap_or_default();
            let name = manifest
                .lines()
                .find_map(|l| l.strip_prefix("name = \""))
                .and_then(|l| l.strip_suffix('"'));
            if let Some(name) = name {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// The first program of `programs` on relibc when the image has no entropy
/// service: that program would end in its start ("posix means entropy").
fn without_entropy(root: &Path, programs: &[ImageProgram]) -> Result<Option<&'static str>, String> {
    if programs.iter().any(|p| p.0 == "entropy") {
        return Ok(None);
    }
    let relibc = relibc_packages(root)?;
    Ok(programs
        .iter()
        .find(|p| relibc.iter().any(|name| name == p.1))
        .map(|p| p.1))
}

/// The ELF file of `package` that the image `image` of this job was written with: a link to
/// the file `image_elf` names at the time of the write (`private_elfs`), which another image
/// of the same name, written later with other features or another profile, leaves as it was.
/// `image` is the path `write_boot_image` or `build_boot_image` returned.
fn private_elf(image: &Path, package: &str) -> PathBuf {
    image.with_extension("").join(package)
}

/// Links the ELF files of the image `name` that `write_shared_boot_image` has just written
/// under `target/images/` into a directory of this job's copy `own` of the image (`private_elf`).
/// The writer of the next image of the name puts new files there and leaves these as they
/// are, and the checks that read the size or the symbols of a program after the image was
/// written read the program of their own image.
fn private_elfs(name: &str, own: &Path) -> Result<(), String> {
    let from = image_elf(&target_dir(), name, "x");
    let from = from
        .parent()
        .ok_or("the directory of the ELF files of an image")?;
    let to = own.with_extension("");
    std::fs::create_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let path = entry
            .map_err(|e| format!("{}: {e}", from.display()))?
            .path();
        let Some(file) = path.file_name() else {
            continue;
        };
        let link = to.join(file);
        if std::fs::hard_link(&path, &link).is_err() {
            std::fs::copy(&path, &link).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// The copy of the ELF file of `package` that the boot image `image` was
/// built from, under the directory `target`.
fn image_elf(target: &Path, image: &str, package: &str) -> PathBuf {
    let dir = image.strip_suffix(".img").unwrap_or(image);
    target.join("images").join(dir).join(package)
}

fn write_boot_image(
    name: &str,
    programs: &[ImageProgram],
    profile: Profile,
) -> Result<PathBuf, String> {
    write_boot_image_with(name, programs, profile, &[])
}

/// `write_boot_image` with the variables `env` set for the build of the
/// programs (rtbench 2 takes the length of its run so).
fn write_boot_image_with(
    name: &str,
    programs: &[ImageProgram],
    profile: Profile,
    env: &[(&str, &str)],
) -> Result<PathBuf, String> {
    write_boot_image_files(name, programs, profile, env, Vec::new())
}

/// `write_boot_image_with` with `extra` files in the image's table of
/// files after those `rootfs::files_of(name)` lists (os-test's tests).
fn write_boot_image_files(
    name: &str,
    programs: &[ImageProgram],
    profile: Profile,
    env: &[(&str, &str)],
    extra: Vec<rootfs::RootFile>,
) -> Result<PathBuf, String> {
    // The jobs of `ci` run as threads of one process, and jobs that differ in the programs or the
    // features of one image name (a probe and its breaks) write the same files under `target/`.
    // The lock of the name holds from the first copy of an ELF file to the end of the image, and the
    // job boots a copy of its own.
    let lock = image_lock(name);
    let _writing = lock.lock().unwrap_or_else(PoisonError::into_inner);
    let chosen = if armed::off() {
        armed::mark_unarmed(programs)
    } else {
        armed::arm(programs)
    };
    let programs = &chosen[..];
    let shared = write_shared_boot_image(name, programs, profile, env, extra)?;
    let own = private_image(name, &shared)?;
    private_elfs(name, &own)?;
    keep_for_release(&own);
    if armed::is_armed(programs) {
        armed::record(&own);
    }
    println!("boot image of this job: {}", own.display());
    Ok(own)
}

thread_local! {
    /// The private images (with their directories of ELF files) that jobs of this thread wrote
    /// and no other job reads: removed when the job ends (`release_private_images`).
    static OWNED_IMAGES: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Set while `build_boot_image` writes an image its cache will hand to other jobs.
    static CACHED_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The private images of the cache of `build_boot_image`: other jobs read them until the run
/// ends (`release_cached_private_images`).
static CACHED_IMAGES: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Writes `value`, filled with NUL to `width` bytes, after `mark` in every place of the boot image
/// `image` that holds the mark: a number or a word that a test program reads at run time, so that
/// boots which differ in it share one build.
pub(crate) fn write_mark(
    image: &Path,
    mark: &str,
    value: &str,
    width: usize,
) -> Result<(), String> {
    let mut bytes = std::fs::read(image).map_err(|e| format!("{}: {e}", image.display()))?;
    set_mark(&mut bytes, mark.as_bytes(), value.as_bytes(), width)
        .map_err(|e| format!("{}: {e}", image.display()))?;
    std::fs::write(image, bytes).map_err(|e| format!("{}: {e}", image.display()))
}

fn set_mark(bytes: &mut [u8], mark: &[u8], value: &[u8], width: usize) -> Result<(), String> {
    let name = String::from_utf8_lossy(mark);
    if value.len() > width {
        return Err(format!("the value of {name} is longer than {width} bytes"));
    }
    let places: Vec<usize> = bytes
        .windows(mark.len())
        .enumerate()
        .filter_map(|(at, w)| (w == mark).then_some(at + mark.len()))
        .collect();
    if places.is_empty() {
        return Err(format!("no program of the image holds the mark {name}"));
    }
    for at in places {
        let cell = bytes
            .get_mut(at..at + width)
            .ok_or_else(|| format!("the mark {name} ends the image"))?;
        cell.fill(0);
        cell[..value.len()].copy_from_slice(value);
    }
    Ok(())
}

/// `write` with the images it makes marked as the cache's.
fn cached_write<T>(write: impl FnOnce() -> T) -> T {
    CACHED_WRITE.with(|c| c.set(true));
    let made = write();
    CACHED_WRITE.with(|c| c.set(false));
    made
}

/// Notes the private image `own` for removal: at the end of the job that wrote it, or at the
/// end of the run when the cache of `build_boot_image` holds it.
fn keep_for_release(own: &Path) {
    if CACHED_WRITE.with(std::cell::Cell::get) {
        CACHED_IMAGES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(own.to_path_buf());
    } else {
        OWNED_IMAGES.with(|o| o.borrow_mut().push(own.to_path_buf()));
    }
}

/// Whether a failure keeps its private images for a look: `STAFETO_KEEP_PRIVATE` is set.
fn keeps_private_images() -> bool {
    std::env::var_os("STAFETO_KEEP_PRIVATE").is_some()
}

/// Removes a private image and its directory of ELF files.
fn remove_private(image: &Path) {
    let _ = std::fs::remove_file(image);
    let _ = std::fs::remove_dir_all(image.with_extension(""));
}

/// Called when a job ends, `failed` or not: removes the private images the job wrote, but a
/// failed job keeps them when `STAFETO_KEEP_PRIVATE` is set, so that the failure can be
/// inspected. Leftovers of killed runs go with the prune of a day (`private_image`).
pub(crate) fn release_private_images(failed: bool) {
    let owned = OWNED_IMAGES.with(|o| std::mem::take(&mut *o.borrow_mut()));
    if failed && keeps_private_images() {
        return;
    }
    for image in owned {
        remove_private(&image);
    }
}

/// Called when a run ends: removes the private images of the cache of `build_boot_image`.
pub(crate) fn release_cached_private_images(failed: bool) {
    let cached = std::mem::take(&mut *CACHED_IMAGES.lock().unwrap_or_else(PoisonError::into_inner));
    if failed && keeps_private_images() {
        return;
    }
    for image in cached {
        remove_private(&image);
    }
}

/// The lock of the image `name`: one for every job that writes it, a different one for another
/// image.
fn image_lock(name: &str) -> Arc<Mutex<()>> {
    static LOCKS: Mutex<Vec<(String, Arc<Mutex<()>>)>> = Mutex::new(Vec::new());
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, lock)) = locks.iter().find(|(n, _)| n == name) {
        return Arc::clone(lock);
    }
    let lock = Arc::new(Mutex::new(()));
    locks.push((name.to_owned(), Arc::clone(&lock)));
    lock
}

/// A copy of the written image `shared` under a name of its own (`target/private-images/`): the
/// copies of one image name differ by the number of the call, so two jobs never boot one file. A
/// copy that is a day old is removed when the first one of a run is made.
fn private_image(name: &str, shared: &Path) -> Result<PathBuf, String> {
    static PRUNE: std::sync::Once = std::sync::Once::new();
    let dir = target_dir().join("private-images");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    PRUNE.call_once(|| {
        let old = std::time::Duration::from_secs(24 * 3600);
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let age = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a > old) {
                let _ = std::fs::remove_file(entry.path());
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    });
    let stem = name.strip_suffix(".img").unwrap_or(name);
    let own = dir.join(format!("{stem}-{}.img", unique_id()));
    std::fs::copy(shared, &own).map_err(|e| format!("{}: {e}", shared.display()))?;
    Ok(own)
}

/// The `cargo build` of the static programs of an image: one build for all of them, each with
/// the features of its entry. `write_shared_boot_image` and `prebuild_programs` start the same
/// command, so that what the second builds is what the first finds built.
fn programs_command(profile: Profile, programs: &[ImageProgram], env: &[(&str, &str)]) -> Command {
    let mut cmd = cargo();
    cmd.envs(env.iter().copied());
    cmd.arg("build").args(profile.args());
    cmd.args(["--target", PROGRAM_TARGET]);
    for (_, package, _, features) in programs {
        if is_dynamic(features) {
            continue;
        }
        cmd.args(["--package", package]);
        for feature in *features {
            cmd.args(["--features", &format!("{package}/{feature}")]);
        }
    }
    cmd
}

/// Builds the static programs of an image ahead of the probe that boots it: the probe's own
/// `cargo build` finds them built and only copies them. The lock of the builds is held for the
/// one build and not for the list, so the probes that build are not kept waiting.
pub(crate) fn prebuild_programs(profile: Profile, programs: &[ImageProgram]) -> Result<(), String> {
    let mut cmd = programs_command(profile, programs, &[]);
    let _building = BUILD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    run_cmd(&mut cmd)
}

fn write_shared_boot_image(
    name: &str,
    programs: &[ImageProgram],
    profile: Profile,
    env: &[(&str, &str)],
    extra: Vec<rootfs::RootFile>,
) -> Result<PathBuf, String> {
    debug_image::keep_to_the_debug_image(name, programs)?;
    if let Some(program) = without_entropy(&root(), programs)? {
        return Err(format!(
            "the image {name} starts {program}, a program on relibc, and has no entropy service"
        ));
    }
    // A build that names the development root reads its file: the keys are made where they are
    // missing, so that no job depends on one that ran before it.
    if env.iter().any(|(key, _)| *key == "STAFETO_PKG_ROOTS") {
        keys::dev_keys(&root())?;
    }
    // Keep virtio-drivers' zerocopy/alloc feature out of the heapless
    // responder's rand_chacha dependency graph.
    let (heapless, drivers): (Vec<_>, Vec<_>) =
        programs.iter().copied().partition(|p| p.1 == "wgd");
    let mut cmd = programs_command(profile, &drivers, env);
    let target = target_dir();
    let mut sources = Vec::new();
    // An image with the layer service sends the paths of every POSIX program of it through that
    // service: each such program has the layer client (`layer_client`), and so has `libc.so`.
    let layered = programs.iter().any(|p| p.1 == "layerd");
    let relibc = if layered {
        relibc_packages(&root())?
    } else {
        Vec::new()
    };
    {
        let _building = BUILD_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        if !heapless.is_empty() {
            run_cmd(&mut programs_command(profile, &heapless, env))?;
        }
        run_cmd(&mut cmd)?;
        let dynamic: Vec<&str> = programs
            .iter()
            .filter(|p| is_dynamic(p.3))
            .map(|p| dynamic_name(p.1, p.3))
            .collect::<Result<_, _>>()?;
        if !dynamic.is_empty() {
            dynamic_programs(&dynamic)?;
        }
        for &(file, package, stack, features) in programs {
            let built = if is_dynamic(features) {
                target
                    .join("libc-so")
                    .join("programs")
                    .join(dynamic_name(package, features)?)
            } else {
                cargo_output(&target, PROGRAM_TARGET, profile, package)
            };
            // The probe of the names speaks to the layer service itself and needs no client in its
            // library (its paths are the probe's own requests).
            if layered && package != "layer-names" && relibc.iter().any(|r| r == package) {
                if is_dynamic(features) {
                    layer_client::check(&target.join("libc-so").join("libc.so"), true)?;
                } else {
                    layer_client::check(&built, false)?;
                    // The pages of the client are a size of the program: the light profile
                    // links with thin link-time optimization, so its programs are larger, and
                    // the images of the normal builds of the same programs keep the check.
                    if profile != Profile::Light {
                        layer_client::check_pages(&built)?;
                    }
                }
            }
            let elf = image_elf(&target, name, package);
            let why = |e: String| format!("{}: {e}", elf.display());
            if let Some(dir) = elf.parent() {
                std::fs::create_dir_all(dir).map_err(|e| why(e.to_string()))?;
            }
            // A new file, not the old one written over: the private copies of an earlier image
            // (`private_elfs`) are links to the old file and keep what it held.
            let _ = std::fs::remove_file(&elf);
            std::fs::copy(&built, &elf).map_err(|e| format!("{}: {e}", built.display()))?;
            sources.push((file, elf, stack));
        }
        // The library and the dynamic programs of the image come from the
        // build of libc.so, as files of stack 0: their ELF files go into the
        // image alone, with the checks and the stripping of the others.
        let shared: Vec<&'static str> = rootfs::sources(&rootfs::files_of(name))
            .iter()
            .chain(rootfs::sources(&extra).iter())
            .filter_map(rootfs::Source::program)
            .filter(|program| rootfs::shared_path(program).is_some())
            .collect();
        if !shared.is_empty() {
            libc_so()?;
        }
        // The dynamic programs of the image decide which libc.so it holds.
        let mut linked = Vec::new();
        for program in &shared {
            if let Some(path) = rootfs::shared_path(program) {
                linked.push(target.join("libc-so").join(path));
            }
        }
        for &(_, package, _, features) in programs {
            if is_dynamic(features) {
                linked.push(
                    target
                        .join("libc-so/programs")
                        .join(dynamic_name(package, features)?),
                );
            }
        }
        for program in shared {
            let from = if program == "libc.so" {
                libc_names::image_library(&target, &linked)
            } else {
                target
                    .join("libc-so")
                    .join(rootfs::shared_path(program).unwrap_or(program))
            };
            let elf = image_elf(&target, name, program);
            let why = |e: String| format!("{}: {e}", elf.display());
            if let Some(dir) = elf.parent() {
                std::fs::create_dir_all(dir).map_err(|e| why(e.to_string()))?;
            }
            let _ = std::fs::remove_file(&elf);
            std::fs::copy(&from, &elf).map_err(|e| format!("{}: {e}", from.display()))?;
            sources.push((program, elf, 0));
        }
    }
    // The break of `net-ntp breaks` is BusyBox of its own, which the image
    // holds in a variant of the package `busybox`.
    let broken_ntpd = programs.iter().any(|p| p.3.contains(&"ntpd-break"));
    write_elf_image(name, &sources, extra, broken_ntpd)
}

/// Strips the symbols and the non-loadable sections off `elf`, the image's
/// copy of the linker's file.
/// The checks of a static program's linked file, before it is stripped: no
/// `PT_INTERP` and no `PT_DYNAMIC` (so no `DT_NEEDED`), a `PT_GNU_STACK` of
/// `stack` bytes, and no undefined name.
fn check_static_elf(elf: &Path, stack: u32) -> Result<(), String> {
    let bytes = std::fs::read(elf).map_err(|e| format!("{}: {e}", elf.display()))?;
    static_headers(&bytes, stack).map_err(|e| format!("{}: {e}", elf.display()))?;
    let nm = Command::new(llvm_tool("llvm-nm")?)
        .args(["-u", "--format=just-symbols"])
        .arg(elf)
        .output()
        .map_err(|e| format!("llvm-nm: {e}"))?;
    let undefined = String::from_utf8_lossy(&nm.stdout).into_owned();
    if !undefined.trim().is_empty() {
        return Err(format!(
            "{}: a static program leaves names undefined: {}",
            elf.display(),
            undefined.split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }
    Ok(())
}

/// The program headers of a static program's ELF file: none of the types
/// PT_INTERP (3) and PT_DYNAMIC (2), and a PT_GNU_STACK (0x6474e551) whose
/// memory size is `stack`.
fn static_headers(bytes: &[u8], stack: u32) -> Result<(), String> {
    let word = |at: usize, len: usize| -> Option<u64> {
        let field = bytes.get(at..at + len)?;
        Some(field.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    };
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
        return Err("is no ELF file".to_owned());
    }
    let (Some(table), Some(size), Some(count)) = (word(32, 8), word(54, 2), word(56, 2)) else {
        return Err("has no program headers".to_owned());
    };
    let mut gnu_stack = None;
    for i in 0..count {
        let at = (table + i * size) as usize;
        match word(at, 4) {
            Some(3) => {
                return Err("names an interpreter (PT_INTERP): it is dynamically linked".to_owned());
            }
            Some(2) => {
                return Err(
                    "has a dynamic section (PT_DYNAMIC): it may name libraries (DT_NEEDED)"
                        .to_owned(),
                );
            }
            Some(0x6474_e551) => gnu_stack = word(at + 40, 8),
            _ => {}
        }
    }
    match gnu_stack {
        Some(n) if n == u64::from(stack) => Ok(()),
        Some(n) => Err(format!(
            "has a stack segment of {n} bytes, {stack} expected"
        )),
        None => Err("has no stack segment (PT_GNU_STACK)".to_owned()),
    }
}

/// Fails when the file at `elf` holds the text of `root`, the build directory.
fn no_build_path(elf: &Path, root: &Path) -> Result<(), String> {
    let bytes = std::fs::read(elf).map_err(|e| format!("{}: {e}", elf.display()))?;
    let root = root
        .canonicalize()
        .map_err(|e| format!("{}: {e}", root.display()))?;
    let text = root.to_string_lossy();
    if bytes
        .windows(text.len())
        .any(|window| window == text.as_bytes())
    {
        return Err(format!(
            "{} holds the build directory's path {text}",
            elf.display()
        ));
    }
    Ok(())
}

fn strip_elf(elf: &Path, objcopy: &Path) -> Result<(), String> {
    run_cmd(Command::new(objcopy).arg("--strip-all").arg(elf))
}

fn write_elf_image(
    name: &str,
    sources: &[(&str, PathBuf, u32)],
    extra: Vec<rootfs::RootFile>,
    broken_ntpd: bool,
) -> Result<PathBuf, String> {
    let target = target_dir();
    let objdump = llvm_tool("llvm-objdump")?;
    let objcopy = llvm_tool("llvm-objcopy")?;
    // The packages of the image go in as package files, the layers of the
    // file service; the table of the image holds the paths of the system
    // (rootfs::layered). A program that only a package names is the
    // package's: the image holds no ELF file of its own for it, and none of
    // the notices that an image holds for a program in its table.
    // An image with nginx holds the key and certificate of the probe CA. They are made here where
    // they are missing, so that no job depends on one that ran before it in the same process.
    if nginx_probe::key_files_of(name, &rootfs::files_of(name)).is_err() {
        probe_ca::ensure(false)?;
    }
    let rootfs::Layered {
        system,
        packages: mut layers,
    } = rootfs::layered(name)?;
    let named_by = |files: &[rootfs::RootFile]| -> Vec<&'static str> {
        rootfs::sources(files)
            .iter()
            .filter_map(rootfs::Source::program)
            .collect()
    };
    let in_table: Vec<&str> = named_by(&system)
        .into_iter()
        .chain(named_by(&extra))
        .collect();
    let in_layers: Vec<&str> = {
        let all: Vec<packages::Package> = layers.iter().map(|l| l.package.clone()).collect();
        named_by(&rootfs::package_files(&all)?)
    };
    // The copy of the ELF file of such a program that the build keeps under
    // target/images/ is stripped as the package's file is, for the probes that
    // read its size or its symbols.
    for (file, elf, _) in sources {
        if in_layers.contains(file) && !in_table.contains(file) {
            strip_elf(elf, &objcopy)?;
        }
    }
    if broken_ntpd {
        let (_, elf, _) = sources
            .iter()
            .find(|(file, _, _)| *file == "busybox-probe")
            .ok_or_else(|| format!("{name}: no BusyBox to break"))?;
        let bytes = std::fs::read(elf).map_err(|e| format!("{}: {e}", elf.display()))?;
        layers
            .iter_mut()
            .find(|l| l.package.name == "busybox")
            .ok_or_else(|| format!("{name}: no package busybox to break"))?
            .replaced
            .push(("/bin/busybox", bytes.leak()));
    }
    let sources: Vec<(&str, PathBuf, u32)> = sources
        .iter()
        .filter(|(file, _, _)| !in_layers.contains(file) || in_table.contains(file))
        .cloned()
        .collect();
    let sources = sources.as_slice();
    let ca_in_table = system.iter().any(|f| f.path == net_tls::CA_BUNDLE);
    // The image carries each program's ELF file without symbols and debug
    // information (the checks below read the linker's file with them): the
    // loader and exec read the loadable segments alone.
    let mut relibc = false;
    let mut dynamic = false;
    let mut ready = false;
    let mut files = Vec::new();
    for (file, elf, _) in sources {
        let why = |e: String| format!("{}: {e}", elf.display());
        disasm::erratum_835769(elf, &objdump)?;
        disasm::erratum_843419(elf)?;
        // The init service; the test images run another program under the same name.
        if elf.file_name().is_some_and(|n| n == "init") {
            disasm::program_marker(elf, &objdump)?;
        }
        if let Some(stack) = static_stack(file) {
            check_static_elf(elf, stack)?;
        }
        if *file == "ramfs" {
            disasm::ram_main_frame(elf, &objdump)?;
        }
        if *file == "layerd" {
            disasm::layerd_main_frame(elf, &objdump)?;
        }
        relibc |= links_relibc(&std::fs::read(elf).map_err(|e| why(e.to_string()))?);
        dynamic |= names_interpreter(&std::fs::read(elf).map_err(|e| why(e.to_string()))?);
        ready |= std::fs::read(elf)
            .map_err(|e| why(e.to_string()))?
            .windows(READY_MARK.len())
            .any(|w| w == READY_MARK);
        strip_elf(elf, &objcopy)?;
        if static_stack(file).is_some() {
            no_build_path(elf, &root())?;
        }
    }
    for (file, elf, stack) in sources {
        let why = |e: String| format!("{}: {e}", elf.display());
        // A program of stack 0 goes into the image as its ELF file alone:
        // the loader, and the programs only files of the table name.
        if *stack == 0 {
            continue;
        }
        let bytes = std::fs::read(elf).map_err(|e| why(e.to_string()))?;
        let program = bootimg::elf::program(&bytes, *stack).map_err(|e| why(e.to_string()))?;
        let written = bootimg::write::program(&program).map_err(|e| why(e.to_string()))?;
        files.push((*file, written, elf.clone()));
    }
    let mut list: Vec<_> = files.iter().map(|(f, b, _)| (*f, b.as_slice())).collect();
    // The files of the layers.
    let layer_files = pkg::image_files(name, &layers)?;
    for (file, bytes) in &layer_files {
        list.push((file.as_str(), bytes.as_slice()));
    }
    // An image with a layer holds the notices of relibc for the programs of
    // its packages, and of the system under /usr/share/licenses/stafeto/,
    // where the table names the file of the image that holds them.
    let relibc = relibc || !layers.is_empty();

    // An image with a program on relibc carries relibc's licence notices.
    let notices = if relibc {
        Some(
            std::fs::read(notices_path())
                .map_err(|e| format!("{NOTICES}: {e}: cargo xtask relibc writes it"))?,
        )
    } else {
        None
    };
    if let Some(notices) = &notices
        && layers.is_empty()
    {
        list.push((NOTICES, notices.as_slice()));
    }
    // An image with BusyBox (GPL-2.0-only) carries its licence, its
    // copyright notice and where its exact source is (GPLv2, 1 and 3).
    let busybox = sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "busybox-probe"));
    let mut busybox_files = if busybox {
        Some(busybox_terms()?)
    } else {
        None
    };
    // The BusyBox of the shell image holds ready-made utilities too (MIT,
    // 0BSD, public domain): their licence texts and exact sources go in the
    // image with BusyBox's.
    let mut ready_licence = None;
    for (_, elf, _) in sources {
        if ready && elf.file_name().is_some_and(|n| n == "busybox-probe") {
            let (licence, source) = ready_terms()?;
            if let Some((_, note)) = &mut busybox_files {
                note.push_str(&source);
            }
            ready_licence = Some(licence);
        }
    }
    if let Some((licence, source)) = &busybox_files {
        list.push((BUSYBOX_LICENSE, licence.as_slice()));
        list.push((BUSYBOX_SOURCE, source.as_bytes()));
    }
    if let Some(licence) = &ready_licence {
        list.push((READY_LICENSE, licence.as_slice()));
    }
    // An image with nano (GPL-3.0-or-later) carries its licence, ncurses'
    // (MIT) and where the exact sources are.
    let nano_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "nano"))
    {
        Some(nano_dialog::nano_terms()?)
    } else {
        None
    };
    if let Some((licence, ncurses, source)) = &nano_files {
        list.push((NANO_LICENSE, licence.as_slice()));
        list.push((NCURSES_LICENSE, ncurses.as_slice()));
        list.push((NANO_SOURCE, source.as_bytes()));
    }
    // An image with bash (GPL-3.0-or-later) carries its licence and where its
    // exact source is.
    let bash_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "bash"))
    {
        Some(bash_terms()?)
    } else {
        None
    };
    if let Some((licence, source)) = &bash_files {
        list.push((BASH_LICENSE, licence.as_slice()));
        list.push((BASH_SOURCE, source.as_bytes()));
    }
    // An image with htop (GPL-2.0-or-later) carries its licence and where the
    // exact source is.
    let htop_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "htop"))
    {
        Some(htop_dialog::htop_terms()?)
    } else {
        None
    };
    if let Some((licence, source)) = &htop_files {
        list.push((HTOP_LICENSE, licence.as_slice()));
        list.push((HTOP_SOURCE, source.as_bytes()));
    }
    // An image with ncdu (MIT) carries its licence and where the exact source
    // is.
    let ncdu_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "ncdu"))
    {
        Some(ncdu_dialog::ncdu_terms()?)
    } else {
        None
    };
    if let Some((licence, source)) = &ncdu_files {
        list.push((NCDU_LICENSE, licence.as_slice()));
        list.push((NCDU_SOURCE, source.as_bytes()));
    }
    // An image with Doom (GPL-2.0-or-later) carries its licence, Freedoom's
    // (BSD-3-Clause) and where the exact sources are.
    let doom_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "doom"))
    {
        Some(doom::terms_files()?)
    } else {
        None
    };
    if let Some(files) = &doom_files {
        for (name, bytes) in files {
            list.push((name, bytes.as_slice()));
        }
    }
    // An image with F-Stack (BSD) carries its licence, the acknowledgements
    // of its four-clause files and where the exact source is.
    let fstack_files = if sources.iter().any(|(_, elf, _)| {
        elf.file_name()
            .is_some_and(|n| n == "fstack-probe" || n == "fast-layer" || n == "nginx-fast")
    }) {
        Some(fstack_probe::terms()?)
    } else {
        None
    };
    if let Some((licence, source)) = &fstack_files {
        list.push((fstack_probe::LICENSE, licence.as_slice()));
        list.push((fstack_probe::SOURCE, source.as_bytes()));
    }
    // An image with OpenSSL (Apache-2.0), curl (curl) or the root
    // certificates (MPL-2.0) carries their licences and where the exact
    // sources are.
    let has = |program: &str| {
        sources
            .iter()
            .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == program))
    };
    let linked: Vec<&str> = ["curl", "nginx", "openssl"]
        .into_iter()
        .filter(|program| has(program))
        .collect();
    let tls_files = net_tls::terms_files(
        &linked,
        has("curl"),
        net_tls::ca_file_of(name, &rootfs::files_of(name))? && ca_in_table,
    )?;
    nginx_probe::key_files_of(name, &rootfs::files_of(name))?;
    for (name, bytes) in &tls_files {
        list.push((name, bytes.as_slice()));
    }
    // An image with nginx (BSD-2-Clause) carries its licence, PCRE2's
    // (BSD-3-Clause with the PCRE2 exception) and where the exact sources
    // are.
    let nginx_files = if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "nginx"))
    {
        Some(nginx_probe::terms_files()?)
    } else {
        None
    };
    if let Some(files) = &nginx_files {
        for (name, bytes) in files {
            list.push((name, bytes.as_slice()));
        }
    }
    // An image with a test of os-test (ISC) carries os-test's licence.
    let os_test = sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "os-test-run"));
    let os_test_licence = if os_test {
        Some(ostest::licence()?)
    } else {
        None
    };
    if let Some((name, licence)) = &os_test_licence {
        list.push((name, licence.as_slice()));
    }
    // The files of the RAM file service: the files its table names, the
    // ELF files of programs as the linker wrote them among them, then the
    // ELF files of the other programs of stack 0 (the loader, `loader.elf`),
    // then the table (rootfs.rs).
    let mut listed = system;
    if !layers.is_empty() {
        let relibc: &'static [u8] = Box::leak(
            notices
                .clone()
                .ok_or_else(|| format!("{name}: no notices of relibc"))?
                .into_boxed_slice(),
        );
        for f in rootfs::system_notices(relibc)? {
            if !listed.iter().any(|g| g.path == f.path) {
                listed.push(f);
            }
        }
    }
    listed.extend(extra);
    // An image with `netd` carries the ENA driver, whose numbers come from
    // BSD-3-Clause headers: the notice goes in under the licences of the system.
    if sources
        .iter()
        .any(|(_, elf, _)| elf.file_name().is_some_and(|n| n == "netd"))
    {
        for f in rootfs::ena_notice() {
            if !listed.iter().any(|g| g.path == f.path) {
                listed.push(f);
            }
        }
    }
    // A program that asks for the dynamic linker needs the library the loader
    // opens for it (spec 2, 3.12.4).
    if dynamic && !listed.iter().any(|f| f.path == rootfs::LIBRARY) {
        return Err(format!(
            "{name}: a program has a PT_INTERP and the image has no {}",
            rootfs::LIBRARY
        ));
    }
    let wanted = rootfs::sources(&listed);
    let read_elf = |program: &str| -> Result<Vec<u8>, String> {
        let (_, elf, _) = sources
            .iter()
            .find(|(file, _, _)| *file == program)
            .ok_or_else(|| format!("{name}: no program {program} for its rootfs"))?;
        std::fs::read(elf).map_err(|e| format!("{}: {e}", elf.display()))
    };
    let mut elf_names = Vec::new();
    let mut elf_bytes = Vec::new();
    for source in &wanted {
        elf_bytes.push(source.bytes(read_elf)?);
        elf_names.push(source.file_name());
    }
    for (file, _, stack) in sources {
        let raw = rootfs::elf_name(file);
        if *stack == 0 && !elf_names.contains(&raw) {
            elf_bytes.push(read_elf(file)?);
            elf_names.push(raw);
        }
    }
    // A VZ machine has no PL031: its runner writes the time of the host into
    // this file before it boots the image (tools/vz-run.swift). The images the
    // EFI loader boots (EC2 and the probe of the loader's time) get the time
    // of the firmware there (boot/efi-loader).
    let seed = rtc::seed_file(0);
    if ["vz", "aws", "efi"].iter().any(|part| name.contains(part))
        && sources
            .iter()
            .any(|(file, _, _)| *file == "posix-clock-service")
    {
        list.push((rtc::SEED_FILE, seed.as_slice()));
    }
    let vpn_fixture = net_probe::vpn_fixture();
    if name == "boot-wgd-probe.img" {
        list.push(("wgd.conf", &vpn_fixture));
    } else if name == "boot-wgd-restart.img"
        || name == "boot-wgd-writable.img"
        || name == "boot-wgd-open.img"
        || name == "boot-wgd-fresh-key.img"
        || name == "boot-wgd-late-join.img"
        || name == "boot-wgd-flood.img"
        || name == "boot-wgd-burst.img"
        || name == "boot-wgd-idle.img"
    {
        list.push((
            "wgd.conf",
            b"# the probe peer\npeer pOCSkrZRwni5dyxWn1+puxPZBrRqtoyd+dwrRAn4ogk= 192.0.2.1\n",
        ));
    }
    let first = list.len() as u32;
    for (file, bytes) in elf_names.iter().zip(&elf_bytes) {
        list.push((file.as_str(), bytes.as_slice()));
    }
    let table = if listed.is_empty() {
        None
    } else {
        Some(rootfs::table_at(
            &listed,
            first,
            list.len() as u32 + 1,
            rootfs::build_time()?,
        )?)
    };
    if let Some(table) = &table {
        list.push(("rootfs", table.as_slice()));
    }
    let image = bootimg::write::image(&list).map_err(|e| format!("{name}: {e}"))?;
    let path = target.join(name);
    std::fs::write(&path, &image).map_err(|e| format!("{}: {e}", path.display()))?;
    let from: Vec<_> = files
        .iter()
        .map(|(f, _, elf)| format!("{f} from {}", elf.display()))
        .collect();
    println!(
        "boot image {} ({} bytes): {}",
        path.display(),
        image.len(),
        from.join(", ")
    );
    Ok(path)
}

/// Init's entry point in the boot image at `path`, read as the kernel
/// reads it.
fn init_entry(path: &Path) -> Result<u64, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let init = bootimg::BootImage::parse(&bytes)
        .and_then(bootimg::BootImage::init)
        .and_then(bootimg::Program::parse)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(init.entry)
}

/// `movz x<rd>, #imm, lsl #(16 * hw)`.
const fn movz(rd: u32, imm: u16, hw: u32) -> u32 {
    0xD280_0000 | hw << 21 | (imm as u32) << 5 | rd
}

/// `movk x<rd>, #imm, lsl #(16 * hw)`.
const fn movk(rd: u32, imm: u16, hw: u32) -> u32 {
    0xF280_0000 | hw << 21 | (imm as u32) << 5 | rd
}

/// `movz x0, #imm`.
const fn movz_x0(imm: u16) -> u32 {
    movz(0, imm, 0)
}

/// `movk x0, #imm, lsl #16`.
const fn movk_x0_lsl16(imm: u16) -> u32 {
    movk(0, imm, 1)
}

/// x<rd> = `value`: a `movz` of its low 16 bits, then a `movk` of each
/// other 16 bits that are not 0.
fn mov(rd: u32, value: u64) -> Vec<u32> {
    let half = |hw: u32| (value >> (16 * hw)) as u16;
    let rest = (1..4).filter(|&hw| half(hw) != 0);
    std::iter::once(movz(rd, half(0), 0))
        .chain(rest.map(|hw| movk(rd, half(hw), hw)))
        .collect()
}

/// `svc #n`.
const fn svc(n: u16) -> u32 {
    0xD400_0001 | (n as u32) << 5
}

/// A boot image whose init xtask writes itself, with no ELF: `code` at
/// RAW_INIT_ENTRY, which is its entry; with `rodata`, a read-only page of
/// zeros on the next page; unless `data_size` is 0, a data segment of
/// that many zero bytes on the page after those.
fn raw_init(code: &[u32], rodata: bool, data_size: u64) -> Result<Vec<u8>, String> {
    let code: Vec<u8> = code.iter().flat_map(|i| i.to_le_bytes()).collect();
    let read_only = if rodata {
        bootimg::Segment {
            vaddr: RAW_INIT_ENTRY + bootimg::PAGE_SIZE,
            mem_size: bootimg::PAGE_SIZE,
            bytes: &[],
        }
    } else {
        bootimg::Segment::EMPTY
    };
    let data = match data_size {
        0 => bootimg::Segment::EMPTY,
        size => bootimg::Segment {
            vaddr: RAW_INIT_ENTRY + bootimg::PAGE_SIZE * (1 + u64::from(rodata)),
            mem_size: size,
            bytes: &[],
        },
    };
    let program = bootimg::Program {
        entry: RAW_INIT_ENTRY,
        stack_size: INIT_STACK_SIZE,
        segments: [
            bootimg::Segment {
                vaddr: RAW_INIT_ENTRY,
                mem_size: bootimg::PAGE_SIZE,
                bytes: &code,
            },
            read_only,
            data,
        ],
    };
    let init = bootimg::write::program(&program).map_err(|e| e.to_string())?;
    bootimg::write::image(&[("init", &init)]).map_err(|e| e.to_string())
}

/// `cargo xtask run` (spec 14): the normal build on the machine of
/// run_machine, with the console on the terminal.
fn run(args: &[String]) -> Result<(), String> {
    let is_store = |a: &String| a == "--store" || a == "--fresh-store";
    let store = args.iter().any(is_store);
    let fresh = args.iter().any(|a| a == "--fresh-store");
    let rest: Vec<String> = args.iter().filter(|a| !is_store(a)).cloned().collect();
    let m = run_machine(&rest, hvf_host)?;
    let a = build(Variant::Normal)?;
    let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
    if store {
        // The disk of the image: a file of its own, which survives the run.
        let file = store_path(&a.boot_image);
        qemu::store_file(&file, STORE_BYTES, fresh)?;
        cmd.args(qemu::store(&file, None));
    }
    run_interactive_qemu(cmd, &a.elf)
}

/// The bytes of the disk file `run --store` attaches: 512 MiB, sparse.
const STORE_BYTES: u64 = 512 << 20;

/// The disk file of the boot image `image`: `target/store-<name>.img`, with
/// the name of the image without its `.img`.
fn store_path(image: &Path) -> PathBuf {
    let name = image.file_stem().map_or_else(
        || "boot".to_owned(),
        |stem| stem.to_string_lossy().into_owned(),
    );
    target_dir().join(format!("store-{name}.img"))
}

fn run_interactive_qemu(cmd: Command, elf: &Path) -> Result<(), String> {
    interactive_qemu(cmd, elf, Stdio::inherit(), None, false, None).map(|_| ())
}

/// What types into the stdin pipe of a run once the flag says a prompt has appeared.
type Feeder = Box<dyn FnOnce(std::process::ChildStdin, &std::sync::atomic::AtomicBool) + Send>;

/// The status init reports for the shell of the interactive image when its
/// line `line` says the shell ended: the exit code, or 128 plus the signal.
fn shell_status(line: &str) -> Option<i32> {
    let rest = line
        .trim()
        .strip_prefix("init: busybox-probe ended: ")?
        .strip_suffix(", not restarted")?;
    if let Some(code) = rest.strip_prefix("exit code ") {
        return code.parse().ok();
    }
    let signal = rest.strip_prefix("signal ")?;
    let number = signal.split(' ').next()?.parse::<i32>().ok()?;
    Some(128 + number)
}

/// Runs `cmd` with the console on the terminal (`-nographic` puts the host
/// terminal in raw mode and carries Ctrl-A X for quitting). With `follow`,
/// the end of the shell stops the machine: init has reported it, nothing
/// more runs, and the shell's status comes back. `feed`, when given, gets
/// the stdin pipe and a flag that turns true once a prompt has appeared.
fn interactive_qemu(
    mut cmd: Command,
    elf: &Path,
    stdin: Stdio,
    feed: Option<Feeder>,
    follow: bool,
    limit: Option<Duration>,
) -> Result<Option<i32>, String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    cmd.arg("-nographic");
    let mut child = cmd
        .stdin(stdin)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    let prompt = std::sync::Arc::new(AtomicBool::new(false));
    let over = std::sync::Arc::new(AtomicBool::new(false));
    if let Some(limit) = limit {
        // A run with a limit is a probe: its machine is stopped when the
        // limit passes (it is our own child).
        let (over, pid) = (over.clone(), child.id().to_string());
        std::thread::spawn(move || {
            let began = std::time::Instant::now();
            while !over.load(Ordering::SeqCst) {
                if began.elapsed() > limit {
                    let _ = Command::new("kill").arg(&pid).status();
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    }
    if let (Some(feed), Some(pipe)) = (feed, child.stdin.take()) {
        let flag = prompt.clone();
        std::thread::spawn(move || feed(pipe, &flag));
    }
    let mut source = child.stdout.take().ok_or("QEMU has no stdout")?;
    let mut output = Vec::new();
    let mut bytes = [0u8; 4096];
    let mut status = None;
    let mut partial = String::new();
    loop {
        let n = std::io::Read::read(&mut source, &mut bytes).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut std::io::stdout(), &bytes[..n])
            .map_err(|e| e.to_string())?;
        std::io::Write::flush(&mut std::io::stdout()).map_err(|e| e.to_string())?;
        output.extend_from_slice(&bytes[..n]);
        if output.len() > 65_536 {
            output.drain(..output.len() - 65_536);
        }
        partial.push_str(&String::from_utf8_lossy(&bytes[..n]));
        if partial.contains("# ") {
            prompt.store(true, Ordering::SeqCst);
        }
        if follow && let Some(code) = partial.lines().find_map(shell_status) {
            status = Some(code);
            // The machine has nothing left to do; this is our own child.
            let _ = child.kill();
            break;
        }
        if let Some(cut) = partial.rfind('\n') {
            partial.drain(..=cut);
        }
    }
    let result = child.wait().map_err(|e| e.to_string())?;
    over.store(true, Ordering::SeqCst);
    let lines: Vec<String> = String::from_utf8_lossy(&output)
        .lines()
        .map(str::to_owned)
        .collect();
    symbolize::backtrace(&lines, elf);
    if status.is_some() || result.success() {
        Ok(status)
    } else {
        Err(format!("QEMU exited with {result}"))
    }
}

/// The machine of `cargo xtask run` with `args` (spec 14): VIRT with
/// none; HVF_V3 with `--hvf` when `host` says HVF runs here (hvf_host), an
/// error with its reason otherwise, which a person asked for and should
/// see; an error for any other arguments.
fn run_machine(
    args: &[String],
    host: impl FnOnce() -> Result<(), String>,
) -> Result<&'static qemu::Machine, String> {
    match args {
        [] => Ok(&qemu::VIRT),
        [flag] if flag == "--hvf" => host().map(|()| &qemu::HVF_V3).map_err(|why| {
            format!("run --hvf needs macOS on Apple Silicon with the Hypervisor framework: {why}")
        }),
        _ => Err(format!("unknown arguments of run: {args:?}\n\n{USAGE}")),
    }
}

/// First ext4 slice: the guest reads the checked-in e2fsprogs image
/// through ext4-view. The image is embedded until a block service exists.
fn ext4ro_probe() -> Result<(), String> {
    let kernel = probe_kernel(&EXT4RO_PROGRAMS)?;
    let image = build_boot_image("boot-ext4ro.img", &EXT4RO_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until(cmd, BOOT_TIMEOUT, None, &kernel.elf)?;
    qemu::expect_init_exit(&output, "boot complete", 0)?;
    println!("ext4 read-only guest probe passed");
    Ok(())
}

fn ramfs_probe() -> Result<(), String> {
    let kernel = probe_kernel(&RAMFS_PROGRAMS)?;
    let image = build_boot_image("boot-ramfs.img", &RAMFS_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until(cmd, BOOT_TIMEOUT, Some("ramfs-probe: ok"), &kernel.elf)?;
    qemu::expect_stopped_on(&output, "ramfs-probe: ok")?;
    // The service reports the size of the ELF file the image carries: the
    // guest's `wc -c` of it is the host's file length.
    let elf = private_elf(&image, "ramfs-probe");
    let host = std::fs::metadata(&elf)
        .map_err(|e| format!("{}: {e}", elf.display()))?
        .len();
    match qemu::number_after(&output.lines, "ramfs-probe: image file size ") {
        Some(guest) if guest == host => {}
        guest => {
            return Err(format!(
                "the guest reads {guest:?} bytes of /bin/ramfs-probe, the ELF file has {host}"
            ));
        }
    }
    println!("RAM file service guest probe passed");
    Ok(())
}

fn posix_abi_probe() -> Result<(), String> {
    posix_abi_boots()?;
    posix_orphans()?;
    posix_thread_probe(false)?;
    posix_cancel_input_probe(false)?;
    posix_shared_probe()?;
    posix_input_probe(false)?;
    posix_interrupt_probe(false)?;
    println!("Rust POSIX C ABI, errno and shared-file guest probes passed");
    Ok(())
}

/// The first two boots of `posix-abi`: the C main on the layer, and the
/// thread-local errno.
fn posix_abi_boots() -> Result<(), String> {
    let kernel = probe_kernel(&POSIX_ABI_PROGRAMS)?;
    let image = build_boot_image("boot-posix-abi.img", &POSIX_ABI_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: posix-abi-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    qemu::expect_marker(&output, "posix-abi-probe: ok")?;
    let data = layer_data(&private_elf(&image, "posix-abi-probe"))?;
    println!("posix-abi-probe: the layer's .data + .bss {data} bytes");
    let image = build_boot_image("boot-posix-tls.img", &POSIX_TLS_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until(cmd, BOOT_TIMEOUT, Some("posix-tls-probe: ok"), &kernel.elf)?;
    qemu::expect_stopped_on(&output, "posix-tls-probe: ok")
}

/// The image of the probe of the POSIX layer built in the strict build
/// (`checked`): there a BAD_HANDLE from a typed call or a drop and a debug
/// assertion of the layer and of its services panic, and no line may say so.
/// The other boots of the POSIX images build with `--release`.
fn posix_abi_strict() -> Result<(), String> {
    let kernel = probe_kernel(&POSIX_ABI_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-abi-strict.img",
        &POSIX_ABI_PROGRAMS,
        TEST_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: posix-abi-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    qemu::expect_marker(&output, "posix-abi-probe: ok")?;
    if let Some(line) = output.lines.iter().find(|l| l.contains("panicked at")) {
        return Err(format!("posix-abi-strict: a program panicked: {line}"));
    }
    println!("posix-abi-strict: the POSIX image boots in the strict build");
    Ok(())
}

/// The command of a run of the kernel that ships with the boot image
/// `image`: on Apple VZ when `vz` (vz::command), in QEMU headless
/// otherwise; and the kernel's artifacts.
fn probe_command(image: &Path, vz: bool) -> Result<(Command, Artifacts), String> {
    probe_command_on(image, vz, None)
}

/// `probe_command` on `machine` when one is given (not with `vz`).
fn probe_command_on(
    image: &Path,
    vz: bool,
    machine: Option<&qemu::Machine>,
) -> Result<(Command, Artifacts), String> {
    let kernel = probe_kernel(&POSIX_ORPHAN_PROGRAMS)?;
    let cmd = if vz {
        vz::command(&kernel.image, image)?
    } else {
        let machine = machine.unwrap_or(
            if PROBES_ON_HVF.load(std::sync::atomic::Ordering::Relaxed) {
                &qemu::HVF_V3
            } else {
                &qemu::VIRT
            },
        );
        let mut cmd = qemu::command(machine, &kernel.image, Some(image));
        cmd.args(qemu::HEADLESS);
        cmd
    };
    Ok((cmd, kernel))
}

/// The process service ends before it registers (feature `exit-early`):
/// init fails the load of each POSIX process, the one that waited for its
/// session and the one loaded after the service ended, and starts neither.
fn posix_orphans() -> Result<(), String> {
    let image = build_boot_image(
        "boot-posix-orphans.img",
        &POSIX_ORPHAN_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let (cmd, kernel) = probe_command(&image, false)?;
    const PEER: &str = "init: clock-peer did not load: the process service ended, not restarted";
    const PROBE: &str =
        "init: posix-abi-probe did not load: the process service ended, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(PROBE), &kernel.elf)?;
    qemu::expect_stopped_on(&output, PROBE)?;
    qemu::expect_line(&output, PEER)?;
    println!("POSIX processes whose service ended fail their loads");
    Ok(())
}

/// Set by `posix-threads-hvf`: the QEMU probes of the pthread images run on
/// the host's processor (HVF, GICv3) and not on TCG.
static PROBES_ON_HVF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `posix-threads-hvf`: the pthread and native survivor images (native jump,
/// router R1 to R8, signals) on the real processor.
fn posix_thread_probe_hvf() -> Result<(), String> {
    if let Err(why) = hvf_host() {
        println!("posix-threads-hvf: skipped: {why}");
        return Ok(());
    }
    PROBES_ON_HVF.store(true, std::sync::atomic::Ordering::Relaxed);
    posix_thread_probe(false)
}

fn posix_thread_probe(vz: bool) -> Result<(), String> {
    posix_thread_first(vz)?;
    if !vz {
        posix_thread_rest()?;
    }
    Ok(())
}

/// The second boot of the rounds of the probe of the threads.
fn posix_thread_rest() -> Result<(), String> {
    stock_thread_boot(
        "boot-posix-threads-rest.img",
        &POSIX_THREAD_REST_PROGRAMS,
        false,
    )
}

/// The first boot of the rounds and the native survivor images; on VZ one boot runs every round.
fn posix_thread_first(vz: bool) -> Result<(), String> {
    native_scopes::both_images(vz, stock_thread_probe, native_scope_probe)?;
    println!("Rust POSIX pthread lifecycle and native survivor guest probes passed");
    Ok(())
}

/// The probe of the threads built with `break-stat-limit-retry`: the storm of stats on the RAM root
/// ends with EMFILE, so the probe does not end ok and says it.
fn posix_thread_stat_break() -> Result<(), String> {
    let image = build_boot_image(
        "boot-posix-threads-stat-break.img",
        &POSIX_THREAD_STAT_BREAK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let (cmd, kernel) = probe_command(&image, false)?;
    let output = run_until(
        cmd,
        boot_timeout(),
        Some("init: posix-abi-probe ended"),
        &kernel.elf,
    )?;
    let storm = output
        .lines
        .iter()
        .find(|l| l.contains("posix-thread-probe: stat storm"))
        .ok_or("no line of the storm of stats")?;
    let failed = storm
        .split(" failed")
        .next()
        .and_then(|h| h.rsplit(' ').next())
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0);
    if failed == 0
        || output
            .lines
            .iter()
            .any(|l| l.contains("posix-thread-probe: ok"))
    {
        return Err(format!(
            "posix-threads-stat-break: the break did not fail the storm: {storm}"
        ));
    }
    println!("posix-threads-stat-break: break-stat-limit-retry is caught: {storm}");
    Ok(())
}

/// The probe of the threads on two CPUs with `break-lock-hook`: the row of
/// the heap held on a second CPU must end in the fault of the recursion.
fn posix_thread_lock_hook_break() -> Result<(), String> {
    let image = build_boot_image(
        "boot-posix-threads-lock-hook-break.img",
        &POSIX_THREAD_LOCK_HOOK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let output = qemu::on_cpus(2, || {
        let (cmd, kernel) = probe_command(&image, false)?;
        run_until(
            cmd,
            boot_timeout(),
            Some("init: posix-abi-probe ended"),
            &kernel.elf,
        )
    })?;
    let reached = output
        .lines
        .iter()
        .position(|l| l.contains("the heap's lock held on a second CPU: taking it"));
    let fault = reached.and_then(|at| {
        output.lines[at..]
            .iter()
            .find(|l| l.contains("process fault: data abort"))
    });
    let Some(fault) = fault else {
        return Err("posix-threads-break-lock-hook: break-lock-hook was not caught".to_owned());
    };
    println!("posix-threads-break-lock-hook: break-lock-hook is caught: {fault}");
    Ok(())
}

/// `cargo xtask posix-threads-spread-breaks`: on two CPUs the probe of the threads built with
/// `break-threads-stay` (every thread on its creator's CPU) stops at the computing threads, and with
/// `break-realtime-turns` (a thread of real time takes a turn) at the threads of real time.
fn posix_thread_spread_breaks() -> Result<(), String> {
    for (feature, image, programs, stage) in [
        (
            "break-threads-stay",
            "boot-posix-threads-stay-break.img",
            &POSIX_THREAD_STAY_BREAK_PROGRAMS,
            "posix-thread-probe: failed stage 471",
        ),
        (
            "break-realtime-turns",
            "boot-posix-threads-turns-break.img",
            &POSIX_THREAD_TURNS_BREAK_PROGRAMS,
            "posix-thread-probe: failed stage 473",
        ),
    ] {
        let image = build_boot_image(image, programs, BOOT_PROFILE)?;
        let output = qemu::on_cpus(2, || -> Result<_, String> {
            let (cmd, kernel) = probe_command(&image, false)?;
            run_until(
                cmd,
                boot_timeout(),
                Some("init: posix-abi-probe ended"),
                &kernel.elf,
            )
        })?;
        qemu::expect_marker(&output, stage)
            .map_err(|e| format!("posix-threads-spread-breaks: {feature} was not caught: {e}"))?;
        println!("posix-threads-spread-breaks: {feature} is caught");
    }
    Ok(())
}

/// The second boot of the probe of the threads with `break-lock-wait-spin`:
/// the waiter for the files' lock with deferred entries spins, and the check
/// of rt (`check-retries`) must stop it.
fn posix_thread_lock_wait_break() -> Result<(), String> {
    let image = build_boot_image(
        "boot-posix-threads-lock-wait-break.img",
        &POSIX_THREAD_LOCK_WAIT_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let (cmd, kernel) = probe_command(&image, false)?;
    run_until(
        cmd,
        boot_timeout(),
        Some("a call was asked again 1000 times under deferred entries"),
        &kernel.elf,
    )
    .map_err(|why| format!("posix-threads-break-lock-wait: not caught: {why}"))?;
    println!("posix-threads-break-lock-wait: break-lock-wait-spin is caught");
    Ok(())
}

/// Each break of `POSIX_THREAD_HANDLER_BREAKS` must fail its own case of the probe.
fn posix_thread_handler_breaks() -> Result<(), String> {
    for (programs, name, case) in &POSIX_THREAD_HANDLER_BREAKS {
        let image = build_boot_image(
            "boot-posix-threads-handler-break.img",
            programs,
            BOOT_PROFILE,
        )?;
        let (cmd, kernel) = probe_command(&image, false)?;
        let output = run_until(
            cmd,
            boot_timeout(),
            Some("init: posix-abi-probe ended"),
            &kernel.elf,
        )?;
        let said = format!("a handler before the block of {case} was forgotten");
        if !output.lines.iter().any(|l| l.contains(&said))
            || output
                .lines
                .iter()
                .any(|l| l.contains("posix-thread-probe: ok"))
        {
            return Err(format!(
                "posix-threads-handler-breaks: {name} was not caught by the case of {case}"
            ));
        }
        println!("posix-threads-handler-breaks: {name} is caught: {said}");
    }
    Ok(())
}

fn stock_thread_probe(vz: bool) -> Result<(), String> {
    if vz {
        stock_thread_boot("boot-posix-threads-vz.img", &POSIX_VZ_THREAD_PROGRAMS, true)
    } else {
        stock_thread_boot(
            "boot-posix-threads.img",
            &POSIX_THREAD_FIRST_PROGRAMS,
            false,
        )
    }
}

/// One boot of the probe of the threads and its checks.
fn stock_thread_boot(
    name: &'static str,
    programs: &'static [ImageProgram],
    vz: bool,
) -> Result<(), String> {
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let (cmd, kernel) = probe_command(&image, vz)?;
    const ENDED: &str = "init: posix-abi-probe ended: exit code 0, not restarted";
    let checked = run_until(cmd, boot_timeout(), Some(ENDED), &kernel.elf).and_then(|output| {
        qemu::expect_stopped_on(&output, ENDED)
            .map_err(|e| format!("{e}; last lines: {:?}", output.lines.last()))?;
        qemu::expect_marker(&output, "posix-thread-probe: ok")?;
        qemu::expect_marker(
            &output,
            "posix-thread-probe: spread: threads of real time with their creator ok",
        )?;
        if !vz {
            let cpus = qemu::cpus().min(8);
            qemu::expect_marker(
                &output,
                &format!("spread: {cpus} computing threads on {cpus} CPUs ok"),
            )?;
        }
        // The second boot holds the cases that need a second CPU: they must
        // run where there is one.
        if !vz && qemu::cpus() > 1 && name == "boot-posix-threads-rest.img" {
            for case in [
                "relink: both waiters woke, one CPU and two",
                "posix-thread-probe: the heap's lock held on a second CPU: taken",
            ] {
                qemu::expect_marker(&output, case)?;
            }
        }
        for line in output.lines.iter().filter(|l| l.contains("speed-up")) {
            println!("{line}");
        }
        qemu::expect_marker(
            &output,
            "credential-probe: a forged identity does not set the clock",
        )?;
        qemu::expect_marker(&output, "posix-sender: nobody may not set the clock")?;
        qemu::expect_marker(
            &output,
            "priority-probe: alone at main's level, at the ceiling above main from the second thread, no helper thread",
        )?;
        qemu::expect_marker(&output, "posix-process: adoption refusals ok")?;
        native_scopes::check_ended_routers(&output.lines, 1)
    });
    if vz {
        vz::stop_hint(checked)?;
    } else {
        checked?;
    }
    println!("Rust POSIX pthread lifecycle guest probe passed");
    Ok(())
}

fn native_scope_probe(vz: bool) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let (name, programs): (&str, &[ImageProgram]) = if vz {
        (
            "boot-posix-native-scopes-vz.img",
            &POSIX_VZ_NATIVE_SCOPE_PROGRAMS,
        )
    } else {
        ("boot-posix-native-scopes.img", &POSIX_NATIVE_SCOPE_PROGRAMS)
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let (cmd, kernel) = probe_command(&image, vz)?;
    const ENDED: &str = "init: posix-procs ended: exit code 0, not restarted";
    let output = run_until(cmd, boot_timeout(), Some(ENDED), &kernel.elf)?;
    let checked = qemu::expect_stopped_on(&output, ENDED)
        .and_then(|()| native_scopes::check_markers(&output.lines))
        .and_then(|()| native_scopes::check_ended_routers(&output.lines, 1));
    if vz { vz::stop_hint(checked) } else { checked }
}

fn posix_cancel_input_probe(vz: bool) -> Result<(), String> {
    let image = if vz {
        build_boot_image(
            "boot-posix-cancel-vz.img",
            &POSIX_VZ_CANCEL_INPUT_PROGRAMS,
            BOOT_PROFILE,
        )?
    } else {
        build_boot_image(
            "boot-posix-cancel.img",
            &POSIX_CANCEL_INPUT_PROGRAMS,
            BOOT_PROFILE,
        )?
    };
    let (cmd, _) = probe_command(&image, vz)?;
    const ENDED: &str = "init: posix-probe ended: exit code 0, not restarted";
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect(
            "posix-cancel-input-probe: cleanup read waiting",
            BOOT_TIMEOUT,
        )?;
        run.send("z")?;
        run.expect(
            "posix-cancel-input-probe: read after cancellation waiting",
            DIALOG_STEP,
        )?;
        run.send("v")?;
        run.expect("posix-cancel-input-probe: ok", DIALOG_STEP)?;
        // Init's end line goes straight to the console and the probe's last lines
        // through the terminal service, so the two come in no fixed order.
        run.expect_seen(ENDED, DIALOG_STEP)
    })();
    run.stop();
    if vz {
        vz::stop_hint(result)?;
    } else {
        result?;
    }
    println!("Rust POSIX cancelled input and cleanup guest probe passed");
    Ok(())
}

fn posix_shared_probe() -> Result<(), String> {
    let kernel = probe_kernel(&POSIX_SHARED_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-shared.img",
        &POSIX_SHARED_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: posix-abi-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    qemu::expect_marker(&output, "posix-shared-probe: ok")?;
    println!("Rust POSIX shared-file guest probe passed");
    Ok(())
}

fn posix_input_probe(vz: bool) -> Result<(), String> {
    let image = if vz {
        build_boot_image(
            "boot-posix-input-vz.img",
            &POSIX_VZ_INPUT_PROGRAMS,
            BOOT_PROFILE,
        )?
    } else {
        build_boot_image("boot-posix-input.img", &POSIX_INPUT_PROGRAMS, BOOT_PROFILE)?
    };
    let (cmd, _) = probe_command(&image, vz)?;
    const ENDED: &str = "init: posix-probe ended: exit code 0, not restarted";
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect(
            "posix-input-probe: files ready while input waits",
            BOOT_TIMEOUT,
        )?;
        run.send("xyz")?;
        run.expect("posix-input-probe: ok", DIALOG_STEP)?;
        // Init's end line goes straight to the console and the probe's last lines
        // through the terminal service, so the two come in no fixed order.
        run.expect_seen(ENDED, DIALOG_STEP)
    })();
    run.stop();
    if vz {
        vz::stop_hint(result)?;
    } else {
        result?;
    }
    println!(
        "Rust POSIX concurrent input guest probe passed on {}",
        if vz { "the Virtio console" } else { "the UART" }
    );
    Ok(())
}

/// Measures the full terminal control interval against a PTY in memory.
fn posix_tty_control_steps() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&POSIX_TTY_CONTROL_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-tty-control-steps.img",
        &POSIX_TTY_CONTROL_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let outcome = qemu::run_until_all(
        cmd,
        Duration::from_secs(180),
        &[
            "init: posix-tty ended",
            "posix-tty: quiet controls sixteen clients ok",
        ],
    )?;
    let dir = target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("posix-tty-control-steps.log"),
        outcome.lines.join("\n") + "\n",
    )
    .map_err(|e| e.to_string())?;
    if !outcome
        .lines
        .iter()
        .any(|line| line == "posix-tty: quiet controls sixteen clients ok")
        || !outcome
            .lines
            .iter()
            .any(|line| line == "init: posix-tty ended: exit code 0, not restarted")
    {
        return Err(
            "quiet terminal controls failed; see target/measure/posix-tty-control-steps.log".into(),
        );
    }
    check_waits(&outcome.lines, &["5"], "terminal control steps")?;
    let maxima = longest_steps(&outcome.lines, "5");
    step_line::within_b(
        &outcome.lines,
        "5",
        step_line::Kinds::Only(&[16, 17, 18, 19, 20]),
    )?;
    for kind in 16..=20 {
        let ticks = maxima
            .iter()
            .find(|row| row.0 == kind)
            .map_or(0, |row| row.1);
        if ticks == 0 || ticks > RAM_STEP_MAX {
            return Err(format!(
                "terminal control kind {kind}: {ticks} ticks, limit {RAM_STEP_MAX}"
            ));
        }
    }
    println!("Quiet terminal controls, sixteen live clients: {maxima:?}");
    Ok(())
}

fn posix_tty_probe(vz: bool, measure: bool) -> Result<(), String> {
    relibc()?;
    let image = if measure {
        build_boot_image(
            "boot-posix-tty-steps.img",
            &POSIX_TTY_STEPS_PROGRAMS,
            BOOT_PROFILE,
        )?
    } else if vz {
        build_boot_image(
            "boot-posix-tty-vz.img",
            &POSIX_TTY_VZ_PROGRAMS,
            BOOT_PROFILE,
        )?
    } else {
        build_boot_image("boot-posix-tty.img", &POSIX_TTY_PROGRAMS, BOOT_PROFILE)?
    };
    let (mut cmd, _) = probe_command(&image, vz)?;
    if measure {
        cmd.args(qemu::ICOUNT);
    }
    const ENDED: &str = "init: posix-tty ended: exit code 0, not restarted";
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect(
            "posix-tty: getlogin_r leaves the walk of getutxent where it stood ok",
            BOOT_TIMEOUT,
        )?;
        // LOG_CONS sent the message to /dev/console (no journal file there).
        run.expect("tty: console-line 3", BOOT_TIMEOUT)?;
        run.expect("posix-tty: settings ok", BOOT_TIMEOUT)?;
        for (i, byte) in b"xyz".iter().copied().enumerate() {
            run.expect(&format!("posix-tty: raw read {i} waits"), DIALOG_STEP)?;
            run.type_raw(&[byte])?;
            run.expect(
                &format!("posix-tty: raw read {i} gave 0x{byte:02x}"),
                DIALOG_STEP,
            )?;
        }
        run.expect("posix-tty: attributes restored", DIALOG_STEP)?;
        run.expect("posix-tty: canonical read waits", DIALOG_STEP)?;
        run.send("hi")?;
        run.expect("posix-tty: canonical read gave 3 bytes", DIALOG_STEP)?;
        for (ask, typed, done) in [
            ("type junk", &b"j"[..], "tcflush dropped the input"),
            ("type more junk", b"m", "TCSAFLUSH dropped the input"),
            ("type k", b"k", "input after a flush is read"),
        ] {
            run.expect(&format!("posix-tty: {ask}"), DIALOG_STEP)?;
            run.type_raw(typed)?;
            run.expect(&format!("posix-tty: {done}"), DIALOG_STEP)?;
        }
        // STOP and START go out between the bytes written.
        run.expect("<\x13>(\x11)", DIALOG_STEP)?;
        run.expect("posix-tty: output flushed", DIALOG_STEP)?;
        run.expect("posix-tty: fresh UART software tail", DIALOG_STEP)?;
        run.expect(
            "posix-tty: UART software output flush acknowledged",
            DIALOG_STEP,
        )?;
        run.expect("posix-tty: output ok", DIALOG_STEP)?;
        run.expect(
            "posix-tty: the layer refused the operations on the names of the terminal",
            DIALOG_STEP,
        )?;
        run.expect("posix-tty: written through /dev/console", DIALOG_STEP)?;
        run.expect("posix-tty: child wrote through /dev/console", DIALOG_STEP)?;
        run.expect(
            "posix-tty: spawned child wrote through the inherited descriptor",
            DIALOG_STEP,
        )?;
        run.expect(
            "posix-tty: spawned child wrote through the descriptor of a file action",
            DIALOG_STEP,
        )?;
        run.expect("posix-tty: foreground changed during read", DIALOG_STEP)?;
        run.send("r")?;
        run.expect("posix-tty: stopped reader resumed", DIALOG_STEP)?;
        run.send("j")?;
        run.expect("posix-tty: job control ok", DIALOG_STEP)?;
        run.expect("posix-tty: detached reader still uses open fd", DIALOG_STEP)?;
        run.send("d")?;
        run.expect(
            "posix-tty: personal detach and fresh attachment ok",
            DIALOG_STEP,
        )?;
        // The crowd of 64 members forks them one by one, and under -icount
        // that takes longer than a dialog step.
        run.expect("posix-tty: type three signals", CROWD_STEP)?;
        run.type_raw(b"\x03\x1c\x1a")?;
        run.expect("posix-tty: three signals in a row ok", DIALOG_STEP)?;
        run.expect("posix-tty: sessions ok", DIALOG_STEP)?;
        run.expect("posix-tty: ok", DIALOG_STEP)?;
        // Init writes its line straight to the console while the probe's last lines travel
        // through the terminal service, so the line can come before "posix-tty: ok".
        run.expect_seen(ENDED, DIALOG_STEP)
    })();
    let output = run.stop();
    if vz {
        vz::stop_hint(result)?;
    } else {
        result?;
    }
    if measure {
        let dir = target_dir().join("measure");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(
            dir.join("posix-tty-steps.log"),
            output.lines.join("\n") + "\n",
        )
        .map_err(|e| e.to_string())?;
        for tag in ["5", "1"] {
            println!(
                "POSIX terminal steps tag {tag}: {:?}",
                longest_steps(&output.lines, tag)
            );
        }
        check_waits(&output.lines, &["1", "5"], "POSIX terminal steps")?;
        check_console_driver_steps(&output.lines)?;
        let tty = longest_steps(&output.lines, "5");
        // This POSIX fixture calls Acquire, SetPgrp, GetPgrp and GetSid.
        // The separate native control probe also measures Controlling.
        for kind in 16..=19 {
            let ticks = tty.iter().find(|row| row.0 == kind).map_or(0, |row| row.1);
            if ticks == 0 {
                return Err(format!(
                    "terminal control kind {kind} made no measured request"
                ));
            }
        }
        let mut edge_codes = Vec::new();
        for line in &output.lines {
            let Some(scan) = line.strip_prefix("tty group scan: group ") else {
                continue;
            };
            let fields: Vec<_> = scan.split_whitespace().collect();
            let [group, ticks, "ticks", "code", code] = fields.as_slice() else {
                return Err(format!("malformed terminal group scan: {line}"));
            };
            let ticks: u64 = ticks.parse().map_err(|_| line.clone())?;
            if ticks == 0 || ticks > RAM_STEP_MAX {
                return Err(format!(
                    "terminal group scan exceeded {RAM_STEP_MAX}: {line}"
                ));
            }
            if *group == "2147483646" {
                edge_codes.push(code.parse::<u32>().map_err(|_| line.clone())?);
            }
        }
        if !edge_codes.contains(&0) || !edge_codes.iter().any(|code| *code != 0) {
            return Err(format!(
                "terminal group scans missed last-slot or absent group: {edge_codes:?}"
            ));
        }
        let process = longest_steps(&output.lines, "1");
        step_line::within_b(&output.lines, "1", step_line::Kinds::Only(&[65]))?;
        let walk = process
            .iter()
            .find(|row| row.0 == 65)
            .map_or(0, |row| row.1);
        // The step does up to 16 deliveries: it is held under B with a
        // reserve of 10 % (0.9 B).
        let walk_bound = TERM_B * 9 / 10;
        if walk == 0 || walk > walk_bound {
            return Err(format!(
                "terminal group walk step took {walk} ticks, bound {walk_bound}"
            ));
        }
    }
    // No echo in raw mode: a byte typed would show before the line that
    // follows its read.
    for line in output
        .lines
        .iter()
        .filter(|l| l.contains("posix-tty: raw read"))
    {
        if !line.starts_with("posix-tty: raw read") {
            return Err(format!("a raw read's line came with an echo: {line:?}"));
        }
    }
    // What tcflush dropped never shows, and what tcflow held shows once.
    if !vz
        && output
            .lines
            .iter()
            .any(|line| line.contains("posix-tty: stale UART software tail"))
    {
        return Err("the flushed UART software tail reached the console".to_owned());
    }
    if output
        .lines
        .iter()
        .any(|l| l.contains("posix-tty: dropped by tcflush"))
    {
        return Err("the output tcflush had to drop reached the console".to_owned());
    }
    let held = output
        .lines
        .iter()
        .filter(|l| l.contains("posix-tty: held by tcflow"))
        .count();
    if held != 1 {
        return Err(format!("the output tcflow held came {held} times"));
    }
    if output.lines.iter().any(|l| l.contains("check failed")) {
        return Err("a check of the probe failed".to_owned());
    }
    println!(
        "POSIX terminal guest probe passed on {}",
        if vz { "the Virtio console" } else { "the UART" }
    );
    Ok(())
}

fn posix_interrupt_probe(vz: bool) -> Result<(), String> {
    posix_interrupt_on(vz, None)
}

fn posix_interrupt_on(vz: bool, machine: Option<&qemu::Machine>) -> Result<(), String> {
    let image = if vz {
        build_boot_image(
            "boot-posix-interrupt-vz.img",
            &POSIX_VZ_INTERRUPT_PROGRAMS,
            BOOT_PROFILE,
        )?
    } else {
        build_boot_image(
            "boot-posix-interrupt.img",
            &POSIX_INTERRUPT_PROGRAMS,
            BOOT_PROFILE,
        )?
    };
    let (cmd, _) = probe_command_on(&image, vz, machine)?;
    const ENDED: &str = "init: posix-probe ended: exit code 0, not restarted";
    // Inject no input until cleanup and recovery have completed.
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect("posix-interrupt-probe: read waits armed", BOOT_TIMEOUT)?;
        run.send("r")?;
        run.expect("posix-interrupt-probe: retry waiting", BOOT_TIMEOUT)?;
        run.send("q")?;
        run.expect("posix-interrupt-probe: ok", DIALOG_STEP)?;
        // Init's end line goes straight to the console and the probe's last lines
        // through the terminal service, so the two come in no fixed order.
        run.expect_seen(ENDED, DIALOG_STEP)
    })();
    run.stop();
    if vz {
        vz::stop_hint(result)?;
    } else {
        result?;
    }
    println!(
        "Rust POSIX interruption guest probe passed on {}{}",
        if vz { "the Virtio console" } else { "the UART" },
        machine.map_or(String::new(), |m| format!(" ({})", m.name))
    );
    Ok(())
}

/// relibc for stafeto in target/relibc/sysroot; nothing when its stamp
/// matches.
/// relibc's licence notices, which tools/check-licenses.py writes from
/// its closure (item 6) and the boot images carry.
fn notices_path() -> PathBuf {
    target_dir().join("relibc/THIRD-PARTY-NOTICES")
}

/// The name of the notices in a boot image.
const NOTICES: &str = "THIRD-PARTY-NOTICES";
/// BusyBox's licence and the note of its notice and source in an image.
const BUSYBOX_LICENSE: &str = "BUSYBOX-LICENSE";
const BUSYBOX_SOURCE: &str = "BUSYBOX-SOURCE";
/// bash's licence and the note of its source in an image.
const BASH_LICENSE: &str = "BASH-LICENSE";
const BASH_SOURCE: &str = "BASH-SOURCE";

/// nano's and ncurses' licences and the note of their sources in an image.
const NANO_LICENSE: &str = "NANO-LICENSE";
const NCURSES_LICENSE: &str = "NCURSES-LICENSE";
const NANO_SOURCE: &str = "NANO-SOURCE";
/// htop's licence and the note of its source in an image.
const HTOP_LICENSE: &str = "HTOP-LICENSE";
const HTOP_SOURCE: &str = "HTOP-SOURCE";
/// ncdu's licence and the note of its source in an image.
const NCDU_LICENSE: &str = "NCDU-LICENSE";
const NCDU_SOURCE: &str = "NCDU-SOURCE";

/// The licence texts of the ready-made utilities in an image, and the symbol
/// a BusyBox that holds them has.
const READY_LICENSE: &str = "UTILITIES-LICENSE";
const READY_MARK: &[u8] = b"ready_getconf_main";

/// The licence texts of the ready-made utilities (tools/build-ready-utils.py)
/// and the note of where their exact sources are, from the manifest the
/// script writes.
fn ready_terms() -> Result<(Vec<u8>, String), String> {
    let work = target_dir().join("ready-utils");
    let manifest = std::fs::read_to_string(work.join("manifest")).map_err(|e| {
        format!("ready-utils/manifest: {e}: python3 tools/build-busybox.py writes it")
    })?;
    let mut licence = Vec::new();
    let mut note = String::from(
        "\nThe same BusyBox holds ready-made utilities, built unchanged from their own\n\
         sources by tools/build-ready-utils.py (UTILITIES-LICENSE has their licences):\n",
    );
    for line in manifest.lines() {
        let [name, url, sha256, spdx, file, applets, digest] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            return Err(format!("ready-utils/manifest: bad line {line:?}"));
        };
        // A source without a licence file has its terms in the notices.
        if file != "-" {
            let text = std::fs::read(work.join(file)).map_err(|e| format!("{file}: {e}"))?;
            licence.extend(format!("==== {name} ({spdx}): {applets} ====\n\n").into_bytes());
            licence.extend(text);
            licence.extend(b"\n\n");
        }
        note.push_str(&format!(
            "{applets}: {name}, {spdx}, {url} (SHA-256 of {digest} {sha256})\n"
        ));
    }
    // The notices of the files of sbase's libutil that carry their own.
    let notices = std::fs::read(work.join("notices")).map_err(|e| {
        format!("ready-utils/notices: {e}: python3 tools/build-busybox.py writes it")
    })?;
    licence.extend(notices);
    Ok((licence, note))
}

/// The value of `NAME = "value"` in the Python script `script`.
fn script_value(script: &str, name: &str) -> Result<String, String> {
    let text =
        std::fs::read_to_string(root().join(script)).map_err(|e| format!("{script}: {e}"))?;
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} = \"")))
        .and_then(|rest| rest.split('"').next())
        .map(str::to_owned)
        .ok_or_else(|| format!("{script}: no {name}"))
}

/// BusyBox's LICENSE (GPLv2 with its note) and the note of BusyBox's
/// copyright and of the exact source of the program in the image.
fn busybox_terms() -> Result<(Vec<u8>, String), String> {
    let licence = notices::licence_text("busybox")?;
    let version = packages::value("busybox", "version")?;
    let sha256 = packages::value("busybox", "sha256")?;
    let relibc = script_value("tools/build-relibc.py", "COMMIT")?;
    let source = format!(
        "busybox-probe holds BusyBox {version}.\n\
         BusyBox is copyrighted by many authors between 1998-2015.\n\
         Licensed under GPLv2 (BUSYBOX-LICENSE). See source distribution for\n\
         detailed copyright notices.\n\n\
         Its source: https://busybox.net/downloads/busybox-{version}.tar.bz2\n\
         (SHA-256 {sha256}), changed and configured by tools/build-busybox.py\n\
         of https://github.com/stafeto/stafeto at commit {}, which also holds\n\
         the probe's main (tests/busybox); linked with relibc\n\
         https://github.com/stafeto/relibc at commit {relibc}\n\
         (THIRD-PARTY-NOTICES).\n",
        rtbench2::commit()
    );
    Ok((licence, source))
}

/// bash's licence and the note of its copyright and of the exact source of
/// the program in the image.
fn bash_terms() -> Result<(Vec<u8>, String), String> {
    let version = packages::value("bash", "version")?;
    let sha256 = packages::value("bash", "sha256")?;
    let licence = notices::licence_text("bash")?;
    let relibc = script_value("tools/build-relibc.py", "COMMIT")?;
    let source = format!(
        "bash holds GNU bash {version}, Copyright (C) the Free Software Foundation, Inc.\n\
         Licensed under GPLv3 or later (BASH-LICENSE).\n\n\
         Its source: https://ftp.gnu.org/gnu/bash/bash-{version}.tar.gz\n\
         (SHA-256 {sha256}), built unchanged by tools/build-bash.py\n\
         of https://github.com/stafeto/stafeto at commit {}; linked with relibc\n\
         https://github.com/stafeto/relibc at commit {relibc}\n\
         (THIRD-PARTY-NOTICES).\n",
        rtbench2::commit()
    );
    Ok((licence, source))
}

/// The builds of relibc and of BusyBox of this run of xtask: one is
/// enough for every check that takes them.
static RELIBC_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static LIBCXX_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static MESA_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static DEQP_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static WESTON_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static LIBC_SO_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static DYNAMIC_BUILT: Mutex<Vec<(String, ())>> = Mutex::new(Vec::new());
static BUSYBOX_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static NANO_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static NET_BUILT: Mutex<Vec<((), ())>> = Mutex::new(Vec::new());
static PACKAGE_SCRIPTS_BUILT: Mutex<Vec<(String, ())>> = Mutex::new(Vec::new());

/// relibc built, once in a run of xtask.
fn relibc() -> Result<(), String> {
    once(&RELIBC_BUILT, (), build_relibc)
}

/// libc++, libc++abi and libunwind built (tools/build-libcxx.py), once in a
/// run of xtask, after relibc: they are compiled against its sysroot.
fn libcxx() -> Result<(), String> {
    once(&LIBCXX_BUILT, (), || {
        relibc()?;
        run_cmd(&mut build_script(root().join("tools/build-libcxx.py")))
    })
}

/// Mesa built (tools/build-mesa.py), once in a run of xtask, after relibc and
/// libc++: it is compiled against the sysroot of the first and with the headers
/// of the second.
fn mesa() -> Result<(), String> {
    once(&MESA_BUILT, (), || {
        libcxx()?;
        run_cmd(&mut build_script(root().join("tools/build-mesa.py")))
    })
}

/// The Wayland stack built for programs on relibc (plan G8v), once in a run of
/// xtask, each part after those it links: libffi, libwayland with its scanner
/// for the host, libxkbcommon with the compiled keymap, pixman for POSIX
/// programs, and weston with the clients weston-simple-shm and
/// weston-simple-damage. The outputs are in target/{libffi,wayland,xkbcommon,
/// pixman-posix,weston}; no guest runs them yet.
fn weston() -> Result<(), String> {
    once(&WESTON_BUILT, (), || {
        relibc()?;
        for script in ["build-libffi.py", "build-wayland.py", "build-xkbcommon.py"] {
            run_cmd(&mut build_script(root().join("tools").join(script)))?;
        }
        run_cmd(build_script(root().join("tools/build-pixman.py")).arg("--posix"))?;
        run_cmd(&mut build_script(root().join("tools/build-weston.py")))
    })
}

/// The dEQP framework built (tools/build-deqp.py), once in a run of xtask,
/// after Mesa: the platform of the tests is compiled with its headers and the
/// program links its archive. CMake and ninja come from the host.
fn deqp() -> Result<(), String> {
    once(&DEQP_BUILT, (), || {
        mesa()?;
        run_cmd(&mut build_script(root().join("tools/build-deqp.py")))
    })
}

/// The Linux reference of the cube (tools/build-mesa-reference.py): Mesa built
/// for the machine and the cube run on it, whose CRCs are printed and compared
/// with the pinned ones of `gles-pbuffer`. It runs on an arm64 Linux machine
/// only (a runner of probe.yml); another host is refused.
fn mesa_reference() -> Result<(), String> {
    if !(cfg!(target_os = "linux") && cfg!(target_arch = "aarch64")) {
        return Err(
            "mesa-reference runs on arm64 Linux only (probe.yml: command=mesa-reference)"
                .to_owned(),
        );
    }
    run_cmd(&mut build_script(
        root().join("tools/build-mesa-reference.py"),
    ))
}

/// libc.so and the programs of its probe built (tools/build-libc-so.py,
/// which stamps both), once in a run of xtask, after relibc: the library is
/// built from the commit of relibc that `relibc()` fetched.
fn libc_so() -> Result<(), String> {
    once(&LIBC_SO_BUILT, (), || {
        relibc()?;
        for subcommand in ["build", "probes"] {
            run_cmd(build_script(root().join("tools/build-libc-so.py")).arg(subcommand))?;
        }
        Ok(())
    })
}

fn build_kit(dir: &Path) -> Result<(), String> {
    libc_so()?;
    run_cmd(
        build_script(root().join("tools/build-kit.py"))
            .arg(dir)
            .arg(pkg::series()),
    )
}

/// Whether an entry of an image's program list is a dynamically linked
/// program: the feature `dynamic` is no feature of a crate. The program is
/// linked against libc.so by `tools/build-libc-so.py programs` from the objects
/// of its package, and its ELF file goes into the image alone (stack 0).
fn is_dynamic(features: &[&str]) -> bool {
    features.contains(&"dynamic")
}

/// The name of the dynamic program of `package` under target/libc-so/programs:
/// the small BusyBox of the probes, the one with the utilities of the shell
/// image, or the package's own.
fn dynamic_name(package: &str, features: &[&str]) -> Result<&'static str, String> {
    Ok(match (package, features.contains(&"utilities")) {
        // The break of `cargo xtask net-ntp breaks`, from objects of its own.
        ("busybox-probe", true) if features.contains(&"ntpd-break") => "busybox-utils-break",
        ("busybox-probe", false) => "busybox",
        ("busybox-probe", true) => "busybox-utils",
        ("busybox-dyn", _) => "busybox",
        ("bash", _) => "bash",
        ("htop", _) => "htop",
        ("nano", _) => "nano",
        ("ncdu", _) => "ncdu",
        ("doom", _) => "doom",
        ("fstack-probe", _) => "fstack-probe",
        ("fast-layer", _) => "fast-layer",
        ("openssl", _) => "openssl",
        ("curl", _) => "curl",
        ("dropbear", _) => "dropbear",
        ("sftp-server", _) => "sftp-server",
        ("busybox-suid", _) => "busybox-suid",
        ("doas", _) => "doas",
        ("nginx", _) => "nginx",
        ("nginx-fast", _) => "nginx-fast",
        _ => {
            return Err(format!(
                "no dynamic build of the program {package} (build-libc-so.py programs links the programs of `dynamic_name`); a static program has no `dynamic` feature in PACKAGE_PROGRAMS and a line in STATIC_PROGRAMS"
            ));
        }
    })
}

/// libc.so and the dynamic programs linked (after the scripts of their
/// packages left the objects), once in a run of xtask.
fn dynamic_programs(names: &[&str]) -> Result<(), String> {
    once(&DYNAMIC_BUILT, names.join(" "), || {
        libc_so()?;
        run_cmd(
            build_script(root().join("tools/build-libc-so.py"))
                .arg("programs")
                .args(names),
        )
    })
}

/// The scripts of the packages of `groups` run, each once in a run of xtask
/// and in the order of the packages (a package after its dependencies).
fn packages_built(groups: &[packages::Group]) -> Result<(), String> {
    packages_built_where(|p| groups.contains(&p.group()) && !p.needs_network_device())
}

/// The scripts of the packages `wanted` accepts, as above.
/// The packages of `packages::BUILD_ONLY` are left out: only `cargo xtask weston` (and its
/// ci step) builds them, so an image build never runs the scripts of the Wayland stack.
/// The programs are compiled against the sysroot of relibc, so relibc comes first here: a
/// sysroot left from before a change of relibc then fails no build of a package.
fn packages_built_where(wanted: impl Fn(&packages::Package) -> bool) -> Result<(), String> {
    relibc()?;
    for package in packages::buildable(packages::load()?, wanted) {
        package_script(&package)?;
    }
    Ok(())
}

/// The script of one package run, once in a run of xtask, after those of
/// the packages linked into it.
fn package_script(package: &packages::Package) -> Result<(), String> {
    let all = packages::load()?;
    for dep in &package.build_depends {
        if let Some(linked) = all.iter().find(|p| p.name == *dep) {
            package_script(linked)?;
        }
    }
    once(&PACKAGE_SCRIPTS_BUILT, package.build.clone(), || {
        run_cmd(&mut build_script(root().join(&package.build)))
    })
}

/// BusyBox and the other packages of the base set built, once in a run of
/// xtask.
fn busybox_build() -> Result<(), String> {
    once(&BUSYBOX_BUILT, (), || {
        packages_built(&[packages::Group::Base])
    })
}

/// The add-on packages built (ncurses, nano, htop, ncdu and bash: the objects
/// that `tools/build-libc-so.py programs` links, and the terminfo entries of
/// the image), once in a run of xtask. The shell image holds all of them,
/// so each dialog needs all.
fn nano_build() -> Result<(), String> {
    once(&NANO_BUILT, (), || {
        packages_built(&[packages::Group::Addon, packages::Group::Fstack])
    })
}

/// The network packages built (OpenSSL, curl, the root certificates, nginx with PCRE2),
/// once in a run of xtask: the images with the network service hold them.
fn net_build() -> Result<(), String> {
    once(&NET_BUILT, (), || {
        packages_built_where(|p| p.group() == packages::Group::Net || p.needs_network_device())
    })
}

/// bash built (its object, which `tools/build-libc-so.py programs` links), once in a run of xtask. It is
/// an add-on like the others, so this builds them all.
fn bash_build() -> Result<(), String> {
    nano_build()
}

fn build_relibc() -> Result<(), String> {
    run_cmd(&mut build_script(root().join("tools/build-relibc.py")))?;
    // The notices follow each build of relibc, each change of the crates
    // the workspace links (Cargo.lock) and of the script that writes them.
    let modified = |path: PathBuf| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let inputs = [
        target_dir().join("relibc/sysroot/lib/libc.a"),
        root().join("Cargo.lock"),
        root().join("tools/check-licenses.py"),
    ];
    let newest = inputs.into_iter().map(modified).max().flatten();
    if modified(notices_path()) < newest {
        run_cmd(
            Command::new("python3")
                .arg(root().join("tools/check-licenses.py"))
                .arg("--notices"),
        )?;
    }
    Ok(())
}

/// Whether the ELF `bytes` has a `PT_INTERP` program header.
fn names_interpreter(bytes: &[u8]) -> bool {
    let word = |at: usize, len: usize| -> Option<u64> {
        let field = bytes.get(at..at + len)?;
        Some(field.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)))
    };
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
        return false;
    }
    let (Some(table), Some(size), Some(count)) = (word(32, 8), word(54, 2), word(56, 2)) else {
        return false;
    };
    (0..count).any(|i| word((table + i * size) as usize, 4) == Some(3))
}

/// Whether the ELF `bytes` links relibc: its start's symbol is there.
fn links_relibc(bytes: &[u8]) -> bool {
    bytes
        .windows(b"relibc_start_v1".len())
        .any(|window| window == b"relibc_start_v1")
}

/// Fails unless the boot image at `path` carries relibc's notices.
fn image_has_notices(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let image =
        bootimg::BootImage::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    let notices = std::fs::read(notices_path()).map_err(|e| format!("{NOTICES}: {e}"))?;
    if !image
        .files()
        .any(|file| file.name == NOTICES && file.data == notices.as_slice())
    {
        return Err(format!("{} carries no {NOTICES}", path.display()));
    }
    // An image with layers names the file in the notices of the system.
    if image.files().any(|f| f.name.ends_with(".stpkg")) {
        let table = image
            .files()
            .find(|f| f.name == "rootfs")
            .ok_or_else(|| format!("{}: no table of files", path.display()))?;
        let table = bootimg::rootfs::Rootfs::parse(table.data, image.count())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let want = "/usr/share/licenses/stafeto/relibc-THIRD-PARTY-NOTICES";
        let held = table
            .find(want)
            .and_then(|n| image.file_at(table.entry(n as u32).file))
            .is_some_and(|f| f.data == notices.as_slice());
        if !held {
            return Err(format!("{} carries no {want}", path.display()));
        }
    }
    Ok(())
}

fn relibc_hello_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&RELIBC_PROGRAMS)?;
    let image = build_boot_image("boot-relibc.img", &RELIBC_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    // The four runs end in any order: the program, then abort and a failed
    // assert, which die by SIGABRT, and a panic of relibc, which exits
    // with 134 itself.
    let ended = (|| {
        for line in [
            "init: relibc-hello ended: exit code 0, not restarted",
            "init: relibc-abort ended: signal 6 (SIGABRT), not restarted",
            "init: relibc-assert ended: signal 6 (SIGABRT), not restarted",
            "init: relibc-panic ended: exit code 134, not restarted",
        ] {
            run.expect_seen(line, BOOT_TIMEOUT)?;
        }
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    ended?;
    for marker in [
        "relibc-hello: printf argc=1 argv0=relibc-hello pi=3.142",
        "relibc-hello: malloc heap x",
        "relibc-hello: fread ",
        "relibc-hello: monotonic ",
        "relibc-hello: gettimeofday, putenv after clearenv, mkstemp errno",
        "relibc-hello: directories, stat, descriptors, mmap, math",
        "relibc-hello: memory streams: short write ENOSPC, seek EINVAL, no descriptor",
        "relibc-hello: long transfers, O_SYNC, aio on threads",
        "relibc-hello: timers with a function in a thread",
        &format!(
            "relibc-hello: cpus conf={0} online={0} mask={0} on=1",
            qemu::cpus()
        ),
        "relibc-hello: constants: _POSIX_VERSION 202405, _POSIX_SUBPROFILE 1, 28 options claimed, timers 202405",
        "relibc-hello: getentropy gives bytes from the service",
        "relibc-hello: ok",
        "RELIBC PANIC: ",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    // A failed assert writes its message with one write (#432), and the
    // console layer sends a line of up to 64 bytes in one call (#445): the
    // line comes whole, whatever the other runs write meanwhile. The head
    // of a longer line of the panic run, which goes out in two calls, can
    // stand in front of it.
    qemu::expect_line_end(
        &outcome,
        "end_badly: hello.c:458: Assertion `how == NULL` failed.",
    )?;
    println!("relibc C-program guest probe passed");
    Ok(())
}

/// The probe of POSIX processes (tests/posix-procs): its checks pass, its
/// child says the PID the parent's posix_spawn gave and the parent's PID,
/// and the child that did not load got no process.
fn posix_poll_probe() -> Result<(), String> {
    posix_poll_run(&[], &[], false).map(drop)
}

/// `cargo xtask posix-poll breaks`: the probe on a layer with `break-poll-labelled-timer` (a timed
/// wait arms its timeout with a labelled copy of the channel and a timer of its own, as before #894)
/// stops at the row that counts the timers of timed waits; on a pipe service with
/// `break-pipe-page-unchecked` (it maps any page a client hands over) the probe stops at the row
/// of the pages the service cannot read; with `break-pollout-one-byte` (writable with one byte
/// free) it stops at the row of the polling loop.
fn posix_poll_breaks() -> Result<(), String> {
    let lines = posix_poll_run(&["break-poll-labelled-timer"], &[], true)?;
    let caught = lines
        .iter()
        .any(|l| l.starts_with("posix-poll: line ") && l.contains("made == 0"));
    let said = lines
        .iter()
        .any(|l| l.contains("a timed wait makes no timer of its own"));
    if !caught || said {
        return Err("posix-poll breaks: break-poll-labelled-timer was not caught by the row of the timers of timed waits".to_owned());
    }
    println!(
        "posix-poll breaks: break-poll-labelled-timer is caught by the row of the timers of timed waits"
    );
    for (feature, row, said) in [
        (
            "break-pipe-page-unchecked",
            "row == 0",
            "pages the service cannot read are refused",
        ),
        (
            "break-pollout-one-byte",
            "spins == 0",
            "a pipe is writable when a whole page is free",
        ),
    ] {
        let features: &'static [&'static str] = Box::leak(Box::new([feature]));
        let lines = posix_poll_run(&[], features, true)?;
        let caught = lines
            .iter()
            .any(|l| l.starts_with("posix-poll: line ") && l.contains(row));
        if !caught || lines.iter().any(|l| l.contains(said)) {
            return Err(format!(
                "posix-poll breaks: {feature} was not caught by its row"
            ));
        }
        println!("posix-poll breaks: {feature} is caught by its row");
    }
    Ok(())
}

/// The probe with the features `extra` on the program; with `broken` the run ends at the first
/// failed row and its lines come back.
fn posix_poll_run(
    extra: &'static [&'static str],
    pipe_extra: &'static [&'static str],
    broken: bool,
) -> Result<Vec<String>, String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let programs: [ImageProgram; 11] = [
        ("init", "init", INIT_STACK_SIZE, &["table-posix-poll"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &["quiet-steps"]),
        POSIX_PROCS_PROGRAMS[1],
        (
            "pipe",
            "pipe",
            PIPE_STACK_SIZE,
            Box::leak(
                [&["quiet-steps", "die-probe"][..], pipe_extra]
                    .concat()
                    .into_boxed_slice(),
            ),
        ),
        POSIX_PROCS_PROGRAMS[3],
        POSIX_PROCS_PROGRAMS[4],
        ("posix-poll", "posix-poll", POSIX_STACK_SIZE, extra),
        POSIX_PROCS_PROGRAMS[6],
        POSIX_PROCS_PROGRAMS[8],
        POSIX_PROCS_PROGRAMS[9],
    ];
    let image = build_boot_image(
        "boot-posix-poll.img",
        Box::leak(Box::new(programs)),
        // The break of the poll probe is told by a row of the probe, and builds light.
        if broken { Profile::Light } else { BOOT_PROFILE },
    )?;
    let kernel = probe_kernel(&programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    if broken {
        let output = run_until(cmd, BOOT_TIMEOUT, Some("posix-poll: line "), &kernel.elf)?;
        return Ok(output.lines);
    }
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: posix-poll ended: ", "posix-poll: ok"],
        &kernel.elf,
    )?;
    qemu::expect_marker(&output, "posix-poll: poll and select of 64 descriptions ok")?;
    qemu::expect_marker(&output, "posix-poll: server gone reports POLLERR, no panic")?;
    qemu::expect_marker(
        &output,
        "posix-poll: a timed wait with nothing ready sleeps once",
    )?;
    qemu::expect_marker(
        &output,
        "posix-poll: a timed wait makes no timer of its own",
    )?;
    qemu::expect_marker(
        &output,
        "posix-poll: a thread made by pthread_create has its timer, and its timed poll waits its time",
    )?;
    qemu::expect_marker(
        &output,
        "posix-poll: a handler that replaces the timer of a wait leaves the next timed wait whole",
    )?;
    qemu::expect_marker(
        &output,
        "posix-poll: pages the service cannot read are refused, the service answers",
    )?;
    qemu::expect_marker(
        &output,
        "posix-poll: a pipe is writable when a whole page is free",
    )?;
    qemu::expect_marker(&output, "posix-poll: ok")?;
    qemu::expect_stopped_on(
        &output,
        "init: posix-poll ended: exit code 0, not restarted",
    )?;
    check_watch_steps(&output.lines)?;
    Ok(output.lines)
}

/// The probe of sockets (tests/posix-sock): AF_UNIX and the loopback, by
/// the property, each with the breakage that makes its check fail.
fn posix_sock_probe() -> Result<(), String> {
    posix_sock_run(false).map(drop)
}

/// The same probe with the pipe service's step statistics: the longest step
/// of each kind stays under term B.
fn posix_sock_steps() -> Result<(), String> {
    let lines = posix_sock_run(true)?;
    let rows = longest_steps(&lines, "4");
    step_line::within_b(&lines, "4", step_line::Kinds::Except(&[64]))?;
    let mut text = String::new();
    for (kind, ticks, detail) in &rows {
        let name = match kind {
            26..=39 | 43 | 44 => format!("socket call {kind}"),
            64 => "heartbeat".to_owned(),
            65 => "own step".to_owned(),
            _ => format!("method {kind}"),
        };
        text += &format!("pipe {kind} {name} {ticks} {detail}\n");
        println!("pipe service {name}: {ticks} ticks, detail {detail}, B {TERM_B}");
    }
    let sockets = rows
        .iter()
        .filter(|r| (26..=39).contains(&r.0) || (43..=44).contains(&r.0))
        .count();
    if sockets < 8 {
        return Err(format!("the socket calls ran too few kinds: {rows:?}"));
    }
    if let Some(row) = rows.iter().find(|r| r.0 != 64 && r.1 > TERM_B) {
        return Err(format!("the pipe service: a step past term B: {row:?}"));
    }
    let worst = rows
        .iter()
        .filter(|r| r.0 != 64)
        .map(|r| r.1)
        .max()
        .unwrap_or(0);
    println!("posix-sock-steps: the worst step {worst} of B {TERM_B}");
    Ok(())
}

const fn sock_programs(steps: &'static [&'static str]) -> [ImageProgram; 11] {
    [
        ("init", "init", INIT_STACK_SIZE, &["table-posix-sock"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &["quiet-steps"]),
        POSIX_PROCS_PROGRAMS[1],
        ("pipe", "pipe", PIPE_STACK_SIZE, steps),
        POSIX_PROCS_PROGRAMS[3],
        POSIX_PROCS_PROGRAMS[4],
        ("posix-sock", "posix-sock", POSIX_STACK_SIZE, &[]),
        POSIX_PROCS_PROGRAMS[6],
        POSIX_PROCS_PROGRAMS[8],
        POSIX_PROCS_PROGRAMS[9],
    ]
}
static SOCK_PROGRAMS: [ImageProgram; 11] = sock_programs(&[]);
static SOCK_PROGRAMS_STEPS: [ImageProgram; 11] = sock_programs(&["steps"]);

fn posix_sock_run(steps: bool) -> Result<Vec<String>, String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let programs: &[ImageProgram] = if steps {
        &SOCK_PROGRAMS_STEPS
    } else {
        &SOCK_PROGRAMS
    };
    let image = build_boot_image("boot-posix-sock.img", programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: posix-sock ended: ", "posix-sock: ok"],
        &kernel.elf,
    )?;
    qemu::expect_marker(&output, "posix-sock: ok")?;
    qemu::expect_stopped_on(
        &output,
        "init: posix-sock ended: exit code 0, not restarted",
    )?;
    Ok(output.lines)
}

/// The probe of message queues, semaphores and shared memory
/// (tests/posix-ipc): by the property, each with the breakage that makes its
/// check fail.
fn posix_ipc_probe() -> Result<(), String> {
    posix_ipc_run(false).map(drop)
}

/// The same probe with the pipe service's step statistics: the longest step
/// of each kind stays under term B.
fn posix_ipc_steps() -> Result<(), String> {
    let lines = posix_ipc_run(true)?;
    let rows = longest_steps(&lines, "4");
    step_line::within_b(&lines, "4", step_line::Kinds::Except(&[64]))?;
    let mut text = String::new();
    for (kind, ticks, detail) in &rows {
        let name = match kind {
            40..=42 => format!("ipc call {kind}"),
            64 => "heartbeat".to_owned(),
            65 => "own step".to_owned(),
            _ => format!("method {kind}"),
        };
        text += &format!("pipe {kind} {name} {ticks} {detail}\n");
        println!("pipe service {name}: {ticks} ticks, detail {detail}, B {TERM_B}");
    }
    let calls = rows.iter().filter(|r| (40..=42).contains(&r.0)).count();
    if calls < 2 {
        return Err(format!("the IPC calls ran too few kinds: {rows:?}"));
    }
    if let Some(row) = rows.iter().find(|r| r.0 != 64 && r.1 > TERM_B) {
        return Err(format!("the pipe service: a step past term B: {row:?}"));
    }
    let worst = rows
        .iter()
        .filter(|r| r.0 != 64)
        .map(|r| r.1)
        .max()
        .unwrap_or(0);
    // The process service answers ShareHeld (kind 19, O(SHARES)) inside a
    // step of the pipe service on a miss of its memory of answers; its
    // steps stay under 0.9 of B too.
    let process = longest_steps(&lines, "1");
    step_line::within_b(&lines, "1", step_line::Kinds::Except(&[64]))?;
    if let Some(row) = process.iter().find(|r| r.0 == 19) {
        println!("process service ShareHeld: {} ticks, B {TERM_B}", row.1);
    } else {
        return Err(format!(
            "the process service ran no ShareHeld step: {process:?}"
        ));
    }
    if let Some(row) = process.iter().find(|r| r.0 != 64 && r.1 > TERM_B * 9 / 10) {
        return Err(format!(
            "the process service: a step past 0.9 of B: {row:?}"
        ));
    }
    if let Some(row) = rows.iter().find(|r| r.0 != 64 && r.1 > TERM_B * 9 / 10) {
        return Err(format!("the pipe service: a step past 0.9 of B: {row:?}"));
    }
    // The file service takes the jobs for the files of segments (IPC_JOBS, kind
    // 63): its step waits in `send` for the pipe service's BROKER_JOBS (kind 45,
    // in the rows above) and runs one job or one portion of a removal.
    check_waits(&lines, &["2", "4"], "IPC job steps")?;
    let files = longest_steps(&lines, "2");
    step_line::within_b(&lines, "2", step_line::Kinds::Except(&[64]))?;
    let Some(jobs) = files.iter().find(|row| row.0 == 63 && row.1 != 0) else {
        return Err(format!("the file service ran no IPC_JOBS step: {files:?}"));
    };
    let waits = longest_waits(&lines, "2")
        .into_iter()
        .find(|row| row.0 == 63)
        .map_or(0, |row| row.1);
    println!(
        "file service IPC_JOBS: {} ticks, wait in send {waits} ticks (of CALL_WAIT_MAX {CALL_WAIT_MAX})",
        jobs.1
    );
    if let Some(row) = files.iter().find(|r| r.0 != 64 && r.1 > TERM_B * 9 / 10) {
        return Err(format!("the file service: a step past 0.9 of B: {row:?}"));
    }
    println!("posix-ipc-steps: the worst step {worst} of B {TERM_B}");
    Ok(())
}

/// relibc's feature that looks a named semaphore up under the lock of
/// `sem_open` and `sem_close` (#1217).
const SEM_LOCK_BREAK: &str = "break-sem-named-lock";

/// The deliberate break of relibc (a local clone): a handler that posts a
/// named semaphore while its thread holds that lock waits for itself.
fn posix_ipc_sem_lock_break() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_LOCAL").is_none() {
        return Err("posix-ipc-break-sem-lock needs STAFETO_RELIBC_LOCAL".to_owned());
    }
    // SAFETY: xtask is single-threaded here; the child builds read the variable.
    unsafe { std::env::set_var("STAFETO_RELIBC_PROBE_BREAK", SEM_LOCK_BREAK) };
    let result = posix_ipc_run(false);
    // SAFETY: as above.
    unsafe { std::env::remove_var("STAFETO_RELIBC_PROBE_BREAK") };
    let said = "posix-ipc: sem_post in a handler did not return";
    if !result?.iter().any(|line| line.contains(said)) {
        return Err(format!("{SEM_LOCK_BREAK} was not caught"));
    }
    println!("posix-ipc-break-sem-lock: {SEM_LOCK_BREAK} is caught: {said}");
    Ok(())
}

const fn ipc_programs(steps: &'static [&'static str]) -> [ImageProgram; 11] {
    [
        ("init", "init", INIT_STACK_SIZE, &["table-posix-ipc"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &["quiet-steps"]),
        ("ramfs", "ramfs", RAMFS_STACK_SIZE, steps),
        ("pipe", "pipe", PIPE_STACK_SIZE, steps),
        // The process service counts its steps in the measuring image: the
        // ShareHeld a wait by address asks of it is one of them.
        (
            "posix-process-service",
            "posix-process-service",
            64 * 1024,
            steps,
        ),
        POSIX_PROCS_PROGRAMS[4],
        ("posix-ipc", "posix-ipc", POSIX_STACK_SIZE, &[]),
        POSIX_PROCS_PROGRAMS[6],
        POSIX_PROCS_PROGRAMS[8],
        POSIX_PROCS_PROGRAMS[9],
    ]
}
static IPC_PROGRAMS: [ImageProgram; 11] = ipc_programs(&[]);
static IPC_PROGRAMS_STEPS: [ImageProgram; 11] = ipc_programs(&["steps"]);
/// `IPC_PROGRAMS` with the break of #1227 in the probe.
static IPC_PROGRAMS_FORK_ENDED: [ImageProgram; 11] = {
    let mut programs = ipc_programs(&[]);
    programs[7].3 = &["break-fork-copies-ended"];
    programs
};

/// The clock of the posix-ipc guest: the steps run counts instructions
/// (`-icount`) on one CPU. With two CPUs or more `-icount` runs the vCPUs
/// in turn, and the rows with many waiters and forks take ten to a hundred
/// times their guest time on one CPU (shared_many does not end in 450 s),
/// so the plain probe runs them under MTTCG, as `layer-load` does.
fn ipc_under_icount(steps: bool, cpus: usize) -> bool {
    steps || cpus <= 1
}

fn posix_ipc_run(steps: bool) -> Result<Vec<String>, String> {
    let programs: &'static [ImageProgram] = if steps {
        &IPC_PROGRAMS_STEPS
    } else {
        &IPC_PROGRAMS
    };
    let output = posix_ipc_boot(programs, steps)?;
    if std::env::var("STAFETO_RELIBC_PROBE_BREAK").is_ok_and(|f| f == SEM_LOCK_BREAK) {
        return Ok(output.lines);
    }
    qemu::expect_marker(&output, "posix-ipc: shm_cancel_point ok")?;
    qemu::expect_marker(&output, "posix-ipc: ok")?;
    qemu::expect_stopped_on(&output, "init: posix-ipc ended: exit code 0, not restarted")?;
    Ok(output.lines)
}

/// A fork that copies the stacks of the joined threads must leave the child
/// short of memory for as many of its own (#1227).
fn posix_ipc_fork_ended_break() -> Result<(), String> {
    let output = posix_ipc_boot(&IPC_PROGRAMS_FORK_ENDED, false)?;
    let said = "posix-ipc: a child of fork could not run ";
    let Some(line) = output.lines.iter().find(|line| line.contains(said)) else {
        return Err(
            "posix-ipc-break-fork-ended: break-fork-copies-ended was not caught".to_owned(),
        );
    };
    println!("posix-ipc-break-fork-ended: break-fork-copies-ended is caught: {line}");
    Ok(())
}

fn posix_ipc_boot(programs: &'static [ImageProgram], steps: bool) -> Result<qemu::Outcome, String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let image = build_boot_image("boot-posix-ipc.img", programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if ipc_under_icount(steps, qemu::cpus()) {
        cmd.args(qemu::ICOUNT);
    }
    run_until_all(
        cmd,
        boot_timeout(),
        &["init: posix-ipc ended: ", "posix-ipc: ok"],
        &kernel.elf,
    )
}

fn posix_pty_probe() -> Result<(), String> {
    posix_pty_probe_in(false)
}
fn posix_pty_steps() -> Result<(), String> {
    posix_pty_probe_in(true)
}

fn posix_pty_probe_in(steps: bool) -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    busybox_build()?;
    let kernel = probe_kernel(if steps { &STEPS } else { &PROGRAMS })?;
    const PROGRAMS: [ImageProgram; 12] = [
        ("init", "init", INIT_STACK_SIZE, &["table-posix-pty"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &[]),
        POSIX_PROCS_PROGRAMS[1],
        ("pipe", "pipe", PIPE_STACK_SIZE, &[]),
        POSIX_PROCS_PROGRAMS[3],
        POSIX_PROCS_PROGRAMS[4],
        ("posix-pty", "posix-pty", POSIX_STACK_SIZE, &[]),
        (
            "busybox-probe",
            "busybox-probe",
            POSIX_STACK_SIZE,
            &["ash-interactive"],
        ),
        POSIX_PROCS_PROGRAMS[6],
        POSIX_PROCS_PROGRAMS[8],
        POSIX_PROCS_PROGRAMS[9],
    ];
    const STEPS: [ImageProgram; 12] = {
        let mut programs = PROGRAMS;
        programs[2].3 = &["quiet-steps"];
        programs[7].3 = &["clone-steps"];
        programs
    };
    let image = build_boot_image(
        if steps {
            "boot-posix-pty-steps.img"
        } else {
            "boot-posix-pty.img"
        },
        if steps { &STEPS } else { &PROGRAMS },
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: posix-pty ended: ", "posix-pty: ok"],
        &kernel.elf,
    )?;
    qemu::expect_marker(&output, "posix-pty: ok")?;
    qemu::expect_stopped_on(&output, "init: posix-pty ended: exit code 0, not restarted")?;
    if steps {
        check_waits(&output.lines, &["5"], "terminal Clone steps")?;
        let measured = longest_steps(&output.lines, "5");
        step_line::within_b(&output.lines, "5", step_line::Kinds::Only(&[7, 65]))?;
        for kind in [7, 65] {
            let ticks = measured
                .iter()
                .find(|row| row.0 == kind)
                .map_or(0, |row| row.1);
            if ticks == 0 || ticks > RAM_STEP_MAX {
                return Err(format!(
                    "terminal Clone 32: kind {kind} took {ticks} ticks, bound {RAM_STEP_MAX}"
                ));
            }
        }
    }
    Ok(())
}

/// The most a step of the terminal service's Watch takes with 16 elements.
const WATCH_FULL_MAX: u64 = 18_000;

/// The most a step of the pipe or terminal service may take besides the
/// signal of life (kind 64): 0.9 of term B. The rest of B is the room for
/// the interrupts that land in a step without a switch (1,310 ticks seen
/// between two builds) and for the shift of phases between builds.
const WATCH_STEP_MAX: u64 = TERM_B * 9 / 10;

/// The bound of a step of the pipe (tag "4") or terminal service: the signal
/// of life (kind 64) is held to term B, every other step to `WATCH_STEP_MAX`.
fn watch_bound(kind: usize) -> u64 {
    if kind == 64 {
        RAM_STEP_MAX
    } else {
        WATCH_STEP_MAX
    }
}

fn check_watch_steps(lines: &[String]) -> Result<(), String> {
    for (tag, methods) in [("4", [14, 15, 16]), ("5", [25, 26, 27])] {
        check_waits(lines, &[tag], "watch steps")?;
        step_line::say_ran_and_wall(lines, tag);
        let steps = longest_steps(lines, tag);
        step_line::within_b(lines, tag, step_line::Kinds::All)?;
        for &(kind, ticks, _) in &steps {
            let bound = watch_bound(kind);
            if ticks == 0 || ticks > bound {
                return Err(format!(
                    "watch service {tag}, kind {kind} exceeded {bound}: {ticks}"
                ));
            }
        }
        let cases: Vec<String> = lines
            .iter()
            .filter(|line| line.starts_with("service case:"))
            .map(|line| line.replacen("service case:", "service step:", 1))
            .collect();
        let full = longest_steps(&cases, tag);
        step_line::within_b(&cases, tag, step_line::Kinds::All)?;
        for &(kind, ticks, _) in &full {
            let bound = watch_bound(kind);
            if ticks == 0 || ticks > bound {
                return Err(format!("watch full case exceeded {bound}: {ticks}"));
            }
        }
        // The pipe service's Watch holds 32 elements, the terminal's 16
        // (a poll of 32 makes two).
        let elements = if tag == "5" { 16 } else { 32 };
        for method in methods {
            if !full
                .iter()
                .any(|&(kind, ticks, detail)| kind == method && ticks != 0 && detail == elements)
            {
                return Err(format!(
                    "watch method {method} has no full {elements}-element measurement: {steps:?}"
                ));
            }
        }
        // The terminal service's Watch of 16 elements (two for a poll of 32) keeps a margin under
        // term B: its elements are met once for each description and the
        // descriptions are found by a bit test.
        if tag == "5"
            && let Some(&(kind, _, detail)) = steps
                .iter()
                .find(|&&(kind, _, detail)| methods.contains(&kind) && detail > 16)
        {
            return Err(format!(
                "terminal service: a Watch step of kind {kind} had {detail} elements, past 16"
            ));
        }
        if tag == "5"
            && let Some(&(kind, ticks, _)) = full
                .iter()
                .find(|&&(kind, ticks, _)| methods.contains(&kind) && ticks > WATCH_FULL_MAX)
        {
            return Err(format!(
                "terminal service: a Watch of 16 elements, kind {kind}, took {ticks}, past {WATCH_FULL_MAX}"
            ));
        }
        if ![64, 65].iter().all(|wanted| {
            steps
                .iter()
                .any(|&(kind, ticks, _)| kind == *wanted && ticks != 0)
        }) {
            return Err(format!(
                "watch service {tag} has no heartbeat/notification or Gone measurement"
            ));
        }
    }
    Ok(())
}
fn posix_jobs_probe() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    busybox_build()?;
    let kernel = probe_kernel(&PROGRAMS)?;
    const PROGRAMS: [ImageProgram; 10] = {
        let mut programs = POSIX_PROCS_PROGRAMS;
        programs[5].3 = &["jobs"];
        programs
    };
    let image = build_boot_image("boot-posix-jobs.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let ended = run.expect_seen(
        "init: posix-procs ended: exit code 0, not restarted",
        BOOT_TIMEOUT,
    );
    let outcome = run.stop();
    ended?;
    qemu::expect_marker(&outcome, "posix-jobs: ok")
}

fn loader_channels_probe() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let kernel = probe_kernel(&PROGRAMS)?;
    const PROGRAMS: [ImageProgram; 11] = [
        ("init", "init", INIT_STACK_SIZE, &["table-loader-channels"]),
        ("uart", "uart", UART_STACK_SIZE, &[]),
        ("tty", "tty", TTY_STACK_SIZE, &[]),
        POSIX_PROCS_PROGRAMS[1],
        POSIX_PROCS_PROGRAMS[2],
        POSIX_PROCS_PROGRAMS[3],
        POSIX_PROCS_PROGRAMS[4],
        (
            "posix-procs",
            "posix-procs",
            POSIX_STACK_SIZE,
            &["terminal"],
        ),
        POSIX_PROCS_PROGRAMS[6],
        POSIX_PROCS_PROGRAMS[8],
        POSIX_PROCS_PROGRAMS[9],
    ];
    let image = build_boot_image("boot-loader-channels.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let deadline = std::time::Instant::now() + BOOT_TIMEOUT;
    let ended = (|| {
        run.expect_seen(
            "init: posix-procs ended: exit code 0, not restarted",
            deadline.saturating_duration_since(std::time::Instant::now()),
        )?;
        // Init's debug exit can precede output already queued through TTY.
        // Search all collected lines so either arrival order is valid.
        run.expect_seen(
            "loader-channels: ok (spawn exec fork, RAM/Clock 48, inherited offsets, closed endpoints)",
            deadline.saturating_duration_since(std::time::Instant::now()),
        )
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    ended?;
    qemu::expect_marker(&outcome, "loader-channels: ok")
}

fn ramfs_gc_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&RAMFS_GC_PROGRAMS)?;
    let image = build_boot_image("boot-ramfs-gc.img", &RAMFS_GC_PROGRAMS, BOOT_PROFILE)?;
    let mut command = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    command.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(command, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(
        &output,
        "ramfs-gc: binding and page reclamation both progress ok",
    )?;
    check_waits(&output.lines, &["2"], "RAM file service steps")?;
    let steps = longest_steps(&output.lines, "2");
    step_line::within_b(&output.lines, "2", step_line::Kinds::All)?;
    for kind in [22, 63, 65] {
        if !steps
            .iter()
            .any(|(seen, ticks, _)| *seen == kind && *ticks != 0)
        {
            return Err(format!(
                "RAM GC probe has no kind {kind} measurement: {steps:?}"
            ));
        }
    }
    if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
        return Err(format!(
            "RAM GC kind {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
        ));
    }
    println!("RAM GC dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    Ok(())
}

fn image_gates_probe(measured: bool, normal: bool) -> Result<(), String> {
    relibc()?;
    const MEASURED: [ImageProgram; 8] = {
        let mut programs = IMAGE_GATES_PROGRAMS;
        programs[1].3 = &["image-gates", "steps"];
        programs[2].3 = &["image-probe", "steps"];
        programs
    };
    const NORMAL: [ImageProgram; 8] = {
        let mut programs = MEASURED;
        programs[1].3 = &["auth-probe", "steps"];
        programs[2].3 = &["steps"];
        programs[4].3 = &["image-gates-normal"];
        programs[5].3 = &["auth-probe"];
        programs
    };
    let (name, programs) = if normal {
        ("boot-image-gates-normal-steps.img", &NORMAL)
    } else if measured {
        ("boot-image-gates-steps.img", &MEASURED)
    } else {
        ("boot-image-gates.img", &IMAGE_GATES_PROGRAMS)
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut command = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    command.args(qemu::HEADLESS);
    if measured {
        command.args(qemu::ICOUNT);
    }
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(command, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(
        &output,
        if normal {
            "posix-files: normal SetId same OpenExec branch and genuine Abort ok"
        } else {
            "posix-files: actual Take Handoff and ambiguous SetId gates ok"
        },
    )?;
    if measured {
        check_waits(&output.lines, &["2"], "RAM file service steps")?;
        let steps = longest_steps(&output.lines, "2");
        step_line::within_b(&output.lines, "2", step_line::Kinds::All)?;
        let required: &[usize] = if normal {
            &[14, 20, 21, 22, 65]
        } else {
            &[14, 17, 20, 21, 22, 23, 65]
        };
        for &kind in required {
            if !steps.iter().any(|(k, ticks, _)| *k == kind && *ticks != 0) {
                return Err(format!(
                    "RAM image probe has no method {kind} measurement: {steps:?}"
                ));
            }
        }
        if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
            return Err(format!(
                "RAM image kind {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
            ));
        }
        println!("RAM image dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    }
    Ok(())
}

fn loader_info_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&PROGRAMS)?;
    const PROGRAMS: [ImageProgram; 8] = {
        let mut programs = LOADER_ABORT_PROGRAMS;
        programs[0].3 = &["table-posix-files", "loader-info"];
        programs[1].3 = &["image-info-probe", "steps"];
        programs[4].3 = &["image-info-probe"];
        programs[5].3 = &["image-info-probe"];
        programs
    };
    let image = build_boot_image("boot-loader-info.img", &PROGRAMS, BOOT_PROFILE)?;
    let mut command = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    command.args(qemu::HEADLESS);
    command.args(qemu::ICOUNT);
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(command, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(
        &output,
        "posix-files: strict image metadata and incoming handle cleanup ok",
    )?;
    check_waits(&output.lines, &["2"], "RAM file service steps")?;
    let steps = longest_steps(&output.lines, "2");
    step_line::within_b(&output.lines, "2", step_line::Kinds::All)?;
    if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
        return Err(format!(
            "RAM image metadata kind {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
        ));
    }
    println!("RAM image metadata dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    Ok(())
}

fn loader_abort_probe(measured: bool) -> Result<(), String> {
    relibc()?;
    const MEASURED: [ImageProgram; 8] = {
        let mut programs = LOADER_ABORT_PROGRAMS;
        programs[1].3 = &["auth-probe", "steps"];
        programs
    };
    let (name, programs) = if measured {
        ("boot-loader-abort-steps.img", &MEASURED)
    } else {
        ("boot-loader-abort.img", &LOADER_ABORT_PROGRAMS)
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut command = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    command.args(qemu::HEADLESS);
    if measured {
        command.args(qemu::ICOUNT);
    }
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(command, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(
        &output,
        "posix-files: genuine loader abort releases retained capture ok",
    )?;
    if measured {
        for count in [16, 96] {
            qemu::expect_marker(
                &output,
                &format!(
                    "posix-files: cleanup audit {count} jobs preserves retained byte and frontend quota ok"
                ),
            )?;
        }
        check_waits(&output.lines, &["2"], "RAM file service steps")?;
        let steps = longest_steps(&output.lines, "2");
        step_line::within_b(&output.lines, "2", step_line::Kinds::All)?;
        for kind in [19, 21, 22, 23, 63, 65] {
            if !steps.iter().any(|(k, ticks, _)| *k == kind && *ticks != 0) {
                return Err(format!(
                    "RAM cleanup audit has no kind {kind} measurement: {steps:?}"
                ));
            }
        }
        if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
            return Err(format!(
                "RAM cleanup audit kind {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
            ));
        }
        println!("RAM cleanup audit dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    }
    Ok(())
}

/// C operations observe the real Process identities and Files proofs.
fn ramfs_cleanup_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&RAMFS_CLEANUP_PROGRAMS)?;
    let image = build_boot_image(
        "boot-ramfs-cleanup.img",
        &RAMFS_CLEANUP_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut command = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    command.args(qemu::HEADLESS);
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(command, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(&output, "ramfs-cleanup: ok")?;
    for owner in ["ramfs-owner-0", "ramfs-owner-1", "ramfs-owner-2"] {
        qemu::expect_marker(
            &output,
            &format!("init: {owner} ended: exit code 0, not restarted"),
        )?;
    }
    Ok(())
}

fn posix_files_probe() -> Result<(), String> {
    posix_files_run(false)
}

fn posix_files_run(measured: bool) -> Result<(), String> {
    posix_files_run_profile(measured, false)
}

fn posix_files_run_profile(measured: bool, data: bool) -> Result<(), String> {
    relibc()?;
    const MEASURED: [ImageProgram; 7] = {
        let mut programs = POSIX_FILES_PROGRAMS;
        programs[1].3 = &["steps"];
        programs
    };
    const DATA: [ImageProgram; 7] = {
        let mut programs = POSIX_FILES_PROGRAMS;
        programs[0].3 = &["table-posix-files", "data-carrier-probe"];
        programs[1].3 = &["steps", "auth-probe"];
        programs[4].3 = &["data-carrier-probe"];
        programs
    };
    let programs = if data {
        &DATA
    } else if measured {
        &MEASURED
    } else {
        &POSIX_FILES_PROGRAMS
    };
    let name = if data {
        "boot-posix-data-steps.img"
    } else if measured {
        "boot-posix-files-steps.img"
    } else {
        "boot-posix-files.img"
    };
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if measured {
        cmd.args(qemu::ICOUNT);
    }
    let ended = "init: posix-files ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ended), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ended)?;
    qemu::expect_marker(&output, "posix-files: raw Change requests ok")?;
    qemu::expect_marker(&output, "posix-files: names and metadata functions ok")?;
    qemu::expect_marker(&output, "posix-files: layer names ok")?;
    qemu::expect_marker(&output, "posix-files: identity and proofs ok")?;
    if !data {
        qemu::expect_marker(
            &output,
            "posix-files: a lost reply of Start, Second, Step, Commit and Release leaves one effect",
        )?;
    }
    if measured {
        check_waits(&output.lines, &["2"], "RAM file service steps")?;
        let steps = longest_steps(&output.lines, "2");
        step_line::within_b(&output.lines, "2", step_line::Kinds::All)?;
        let required: &[usize] = if data {
            &[
                15, 19, 21, 25, 35, 36, 37, 38, 39, 40, 41, 42, 44, 45, 46, 47, 48, 65,
            ]
        } else {
            &[15, 19, 21, 25, 44, 45, 46, 47, 48, 65]
        };
        for &kind in required {
            if !steps.iter().any(|(k, ticks, _)| *k == kind && *ticks != 0) {
                return Err(format!(
                    "RAM credential probe has no method {kind} measurement: {steps:?}"
                ));
            }
        }
        if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
            return Err(format!(
                "RAM method {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
            ));
        }
        println!("RAM credential dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    }
    Ok(())
}

fn posix_lock_ring_probe(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_LOCK_RING_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-lock-ring.img",
        &POSIX_LOCK_RING_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS).args(qemu::ICOUNT);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let mut ended = 0u8;
    let result = (|| {
        while ended != 15 {
            let line = run.expect_line(
                "all four genuine payer families to exit",
                |line| line.starts_with("init: lock-ring-") && line.contains(" ended:"),
                Duration::from_secs(30),
            )?;
            for family in 0..4 {
                if line.starts_with(&format!("init: lock-ring-{family} ended:")) {
                    if line != format!("init: lock-ring-{family} ended: exit code 0, not restarted")
                    {
                        return Err(format!("genuine ring family failed: {line}"));
                    }
                    ended |= 1 << family;
                }
            }
        }
        Ok(())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    result?;
    for family in 0..4 {
        qemu::expect_marker(
            &outcome,
            &format!("posix-procs: genuine ring16 family {family} ok"),
        )?;
    }
    qemu::expect_marker(&outcome, "posix-procs: ring16 result deadlock=1 success=15")?;
    let steps = longest_steps(&outcome.lines, "2");
    step_line::within_b(&outcome.lines, "2", step_line::Kinds::All)?;
    println!("RAM ring16 dispatches (B {RAM_STEP_MAX}): {steps:?}");
    if steps.iter().any(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
        return Err(format!("ring16 dispatch exceeds {RAM_STEP_MAX}: {steps:?}"));
    }
    Ok(())
}

fn posix_lifetimes_probe(machine: &qemu::Machine) -> Result<(), String> {
    posix_lifetimes_run(machine, LifetimeProbe::Full)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LifetimeProbe {
    Full,
    Rules,
    Core,
    Pages,
    Fifo,
}

fn check_lock_steps(
    name: &str,
    steps: &[(usize, u64, u64)],
    required: &[usize],
) -> Result<(), String> {
    for kind in required {
        if !steps
            .iter()
            .any(|(measured, ticks, _)| measured == kind && *ticks != 0)
        {
            return Err(format!(
                "{name}: missing positive RAM method {kind} measurement"
            ));
        }
    }
    // Every step of the service stays under 0.9 of term B (the bound of the netd probes); the
    // three longest kinds and a warning for each kind above the margin go to the console.
    net_probe::say_margin(name, steps);
    ram_step_verdict(name, steps)
}

/// The longest step the guard allows for any kind of the RAM file service, the lock request
/// (kind 50) included: 0.9 of term B, the project's bound. The tenth of term B left above it is
/// the allowance for interrupts and phase shifts. The margin (`net_probe::STEP_MARGIN`) only
/// warns, through `say_margin`.
fn ram_step_limit() -> u64 {
    net_probe::STEP_MAX
}

/// Fails when a step of the RAM file service passes its limit (`ram_step_limit`).
fn ram_step_verdict(name: &str, steps: &[(usize, u64, u64)]) -> Result<(), String> {
    match steps.iter().find(|(_, ticks, _)| *ticks > ram_step_limit()) {
        Some((kind, ticks, detail)) => Err(format!(
            "{name}: the RAM step of kind {kind} takes {ticks} ticks (detail {detail}), past its limit ({}): {steps:?}",
            ram_step_limit()
        )),
        None => Ok(()),
    }
}

/// The detail of a lock request that sets (`own_step::SET` of ramfs): the locks of the inode
/// before (bits 8 to 15) and after (bits 0 to 7).
fn lock_set_detail(detail: u64) -> Option<(u64, u64)> {
    (detail >> 48 == 9).then_some(((detail >> 8) & 0xff, detail & 0xff))
}

/// The detail of a close event (`own_step::CLOSE`): the records of the table before (bits 16 to
/// 31) and after (bits 0 to 15).
fn lock_close_detail(detail: u64) -> Option<(u64, u64)> {
    (detail >> 48 == 10).then_some(((detail >> 16) & 0xffff, detail & 0xffff))
}

/// The two cases of the page probe in which a live owner releases 64 paid pages in one request
/// (one unlock of the whole file, one close of the descriptor): their markers must be there, and
/// the longest kind 50 step and the longest kind 49 step of each case, own work with its
/// preemptions, are told. The hard checks of the probe judge them with every other step; the
/// numbers are the measurement. A step the console did not tell stayed at or under the longest
/// step of its kind before the case.
fn fragment_release_report(lines: &[String]) -> Result<(), String> {
    const CASES: [(&str, &str, &str); 2] = [
        (
            "unlock of the whole file",
            "posix-procs: fragmented lock pages unlock of the whole file: begin",
            "posix-procs: fragmented lock pages close of the descriptor: begin",
        ),
        (
            "close of the descriptor",
            "posix-procs: fragmented lock pages close of the descriptor: begin",
            "posix-procs: fragmented lock pages ready:",
        ),
    ];
    for (name, begin, next) in CASES {
        let end = format!("posix-procs: fragmented lock pages {name}: end, all 64 pages released");
        if !lines.iter().any(|l| l.contains(&end)) {
            return Err(format!(
                "fragmented lock page: the case {name:?} did not end"
            ));
        }
        let unlock = |d: u64| lock_set_detail(d) == Some((64, 0));
        let close = |d: u64| lock_close_detail(d).is_some_and(|(b, a)| b >= 64 && b - a == 64);
        for (kind, accepts) in [
            (50usize, &unlock as &dyn Fn(u64) -> bool),
            (49, &close as &dyn Fn(u64) -> bool),
        ] {
            match step_line::longest_between(lines, begin, next, "2", kind, accepts) {
                Some(step) => println!(
                    "fragmented lock page, {name}: kind {kind} step {} ticks raw, {} judged, {} preemptions, detail {}",
                    step.ticks,
                    step.judged(),
                    step.preempts,
                    step.detail
                ),
                None => println!(
                    "fragmented lock page, {name}: no line of a kind {kind} step with 64 records released (it did not pass the longest step of its kind)"
                ),
            }
        }
    }
    Ok(())
}

fn posix_lifetimes_run(machine: &qemu::Machine, probe: LifetimeProbe) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let programs = match probe {
        LifetimeProbe::Full => &POSIX_LIFETIMES_PROGRAMS,
        LifetimeProbe::Rules => &POSIX_LOCK_LIFECYCLE_PROGRAMS,
        LifetimeProbe::Core => &POSIX_LOCK_CORE_PROGRAMS,
        LifetimeProbe::Pages => &POSIX_LOCK_PAGE_PROGRAMS,
        LifetimeProbe::Fifo => &POSIX_LOCK_FIFO_PROGRAMS,
    };
    let image_name = match probe {
        LifetimeProbe::Full => "boot-posix-lifetimes.img",
        LifetimeProbe::Rules => "boot-posix-lock-rules.img",
        LifetimeProbe::Core => "boot-posix-lock-core.img",
        LifetimeProbe::Pages => "boot-posix-lock-pages.img",
        LifetimeProbe::Fifo => "boot-posix-lock-fifo.img",
    };
    let image = build_boot_image(image_name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::ICOUNT);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let ended = run.expect_line(
        "the PID lifetime probe to exit",
        |line| line.starts_with("init: posix-procs ended:"),
        // The page probe builds its 64-page shape three times.
        Duration::from_secs(if probe == LifetimeProbe::Pages {
            60
        } else {
            30
        }),
    );
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    // The page probe's wait of 60 s is the host's time; any other end is a fault.
    let ended = ended.map_err(|e| {
        if probe == LifetimeProbe::Pages && e.starts_with("timed out waiting for") {
            format!("{}{e}", ci::TIMING_MARK)
        } else {
            e
        }
    });
    if ended? != "init: posix-procs ended: exit code 0, not restarted" {
        return Err("the PID lifetime probe failed".into());
    }
    if probe == LifetimeProbe::Fifo {
        qemu::expect_marker(
            &outcome,
            "posix-procs: full lock FIFO: genuine 65th WAIT refused with NO_LOCKS",
        )?;
        qemu::expect_marker(
            &outcome,
            "posix-procs: full lock FIFO: 64 compatible queued OFDs, 64 held PID records, GET canonical and SET ENOLCK atomic",
        )?;
        let steps = longest_steps(&outcome.lines, "2");
        step_line::within_b(&outcome.lines, "2", step_line::Kinds::All)?;
        println!("RAM full FIFO and inode dispatches (B {RAM_STEP_MAX}): {steps:?}");
        return check_lock_steps("full FIFO and inode", &steps, &[50, 54, 65]);
    }
    if probe == LifetimeProbe::Pages {
        qemu::expect_marker(
            &outcome,
            "posix-procs: fragmented lock pages: 64 paid pages, 64 target records, one PID death, all pages reclaimed",
        )?;
        qemu::expect_marker(
            &outcome,
            "posix-procs: lock sweep share: clients below the service keep their time through the sweep of locked inodes",
        )?;
        fragment_release_report(&outcome.lines)?;
        let steps = longest_steps(&outcome.lines, "2");
        step_line::within_b(&outcome.lines, "2", step_line::Kinds::All)?;
        println!("RAM fragmented lock page dispatches (B {RAM_STEP_MAX}): {steps:?}");
        return check_lock_steps("fragmented lock page", &steps, &[50, 65]);
    }
    if probe == LifetimeProbe::Core {
        qemu::expect_marker(&outcome, "posix-procs: full inode lock core ok")?;
        let steps = longest_steps(&outcome.lines, "2");
        step_line::within_b(&outcome.lines, "2", step_line::Kinds::All)?;
        println!("RAM full inode lock dispatches (B {RAM_STEP_MAX}): {steps:?}");
        return check_lock_steps("full inode lock", &steps, &[50, 49, 55]);
    }
    if probe == LifetimeProbe::Rules {
        qemu::expect_marker(&outcome, "posix-procs: lock lifecycle rules ok")?;
        return Ok(());
    }
    qemu::expect_marker(&outcome, "posix-procs: PID lifetime page ok")?;
    for marker in [
        "posix-procs: holder conversions bypass queued PID and OFD writers ok",
        "posix-procs: public nonblocking locks, canonical fields, PID close and OFD fork ok",
        "posix-procs: public lock replies lost to a signal repeat with the same result ok ticks=",
        "posix-procs: lock depth within 16 KiB, nested SIGUSR1 close, siglongjmp and thread departure ok",
        "posix-procs: true WAIT unlock, SIGUSR1, restart, close/reuse and canonical success ok",
        "posix-procs: genuine FIFO compatible Reads, blocked older Write cancellation and later PID SET ok",
        "posix-procs: WAIT thread end, fork with exec in the child and slot reuse ok",
        "posix-procs: pending WAIT of a dead process leaves nothing in the service ok",
        "posix-procs: WAIT left by a jump from the handler, twenty turns ok",
        "posix-procs: genuine PID cycle EDEADLK and OFD noncycle ok",
        "posix-procs: PID deadlock explores every reader and every waiter ok",
        "posix-procs: six inodes retain 384 locks, inode64 ENOLCK is atomic and slots reuse ok",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    qemu::expect_marker(
        &outcome,
        "RAM close event: exact replay, stale body, physical I/O and 32-reference birth cleanup ok",
    )?;
    for marker in [
        "POSIX close receipts: event loss, physical loss and helper reuse ok",
        "POSIX close signal: genuine SIGUSR1 siglongjmp preserves physical debt and reused fd ok",
        "POSIX close places: all 16 Closing and 16 Control slots retain independent progress ok",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    check_waits(&outcome.lines, &["2"], "RAM close event steps")?;
    let steps = longest_steps(&outcome.lines, "2");
    step_line::within_b(&outcome.lines, "2", step_line::Kinds::All)?;
    qemu::expect_marker(
        &outcome,
        "RAM native locks: genuine PID, OFD conflict, unlocked query, repeat and closed description ok",
    )?;
    for kind in [49, 50, 66] {
        if !steps
            .iter()
            .any(|(measured, ticks, _)| *measured == kind && *ticks != 0)
        {
            return Err(format!(
                "RAM close event probe has no method {kind} measurement: {steps:?}"
            ));
        }
    }
    if let Some((kind, ticks, _)) = steps.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
        return Err(format!(
            "RAM close event method {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {steps:?}"
        ));
    }
    println!("RAM close event dispatches under icount (B {RAM_STEP_MAX}): {steps:?}");
    Ok(())
}

fn posix_math_probe() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    busybox_build()?;
    let kernel = probe_kernel(&POSIX_MATH_PROGRAMS)?;
    let image = build_boot_image("boot-posix-math.img", &POSIX_MATH_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    for marker in [
        "posix-math: float double and binary128 long double ok",
        "posix-math: long double constants of binary128 ok",
        "posix-math: NaN and signed zero ok",
        "posix-math: underflow flags of asin atan atan2 fma ok",
        "posix-math: exp10 accuracy ok",
        "posix-math: rounding and exceptions ok",
        "posix-math: thread floating-point isolation ok",
        "posix-math: done failures 0",
        "init: posix-procs ended: exit code 0, not restarted",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    Ok(())
}

fn posix_park_probe() -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    let kernel = probe_kernel(&POSIX_PARK_PROGRAMS)?;
    let image = build_boot_image("boot-posix-park.img", &POSIX_PARK_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    for marker in [
        "posix-park: a park does not lose the end of poll",
        "posix-park: a park does not lose the end of the open of a FIFO",
        "posix-park: a park does not lose the end of a wait by address",
        "posix-park: a park does not lose the end of a timed wait by address",
        "posix-park: a park does not lose the end of sigwait",
        "posix-park: a park does not lose the end of a cancelled sigwait",
        "posix-park: done failures 0",
        "init: posix-procs ended: exit code 0, not restarted",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    Ok(())
}

fn posix_fifo_probe() -> Result<(), String> {
    posix_fifo_run(false)
}

fn posix_fifo_run(steps: bool) -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    busybox_build()?;
    let kernel = probe_kernel(if steps {
        &POSIX_FIFO_STEPS_PROGRAMS
    } else {
        &POSIX_FIFO_PROGRAMS
    })?;
    let image = build_boot_image(
        if steps {
            "boot-posix-fifo-steps.img"
        } else {
            "boot-posix-fifo.img"
        },
        if steps {
            &POSIX_FIFO_STEPS_PROGRAMS
        } else {
            &POSIX_FIFO_PROGRAMS
        },
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if steps {
        cmd.args(qemu::ICOUNT);
    }
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    for marker in [
        "posix-fifo: creation and nonblocking rendezvous ok",
        "posix-fifo: independent opens, atomic data, EOF and SIGPIPE ok",
        "posix-fifo: poll and select readiness ok",
        "posix-fifo: blocking rendezvous and cancellation ok",
        "posix-fifo: 80 opens under signals ok",
        "posix-fifo: unlink generation and fork exec custody ok",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    if steps {
        qemu::expect_marker(&outcome, "posix-fifo: idle tail done")?;
        const FIFO_STEP_MAX: u64 = RAM_STEP_MAX * 9 / 10;
        check_waits(&outcome.lines, &["2", "4"], "FIFO service steps")?;
        let own = longest_steps(&outcome.lines, "2")
            .into_iter()
            .find(|row| row.0 == 60)
            .map_or(0, |row| row.1);
        let waiting = longest_waits(&outcome.lines, "2")
            .into_iter()
            .find(|row| row.0 == 60)
            .map_or(0, |row| row.1);
        if waiting == 0 {
            return Err(format!(
                "FIFO grant own {own} ticks has no measured broker wait"
            ));
        }
        println!(
            "FIFO grant own {own} ticks, broker wait {waiting} ticks, conservative combined {} ticks",
            own + waiting
        );
        for (tag, required) in [
            ("2", &[60, 61][..]),
            ("4", &[18, 19, 20, 21, 22, 23, 24, 25][..]),
        ] {
            let measured = longest_steps(&outcome.lines, tag);
            step_line::within_b(&outcome.lines, tag, step_line::Kinds::All)?;
            for kind in required {
                if !measured.iter().any(|row| row.0 == *kind && row.1 != 0) {
                    return Err(format!(
                        "FIFO service {tag} has no method {kind} measurement: {measured:?}"
                    ));
                }
            }
            if let Some(row) = measured.iter().find(|row| row.1 > FIFO_STEP_MAX) {
                return Err(format!(
                    "FIFO service {tag} method {} took {} ticks, reserve bound {FIFO_STEP_MAX}",
                    row.0, row.1
                ));
            }
            println!(
                "FIFO service {tag} dispatch ticks (reserve bound {FIFO_STEP_MAX}): {measured:?}"
            );
        }
    }
    Ok(())
}

/// The probes of faults, signals and `mprotect` on the Cortex-A53 with the
/// kernel entered at EL2, as on the PinePhone.
fn posix_el2_probes() -> Result<(), String> {
    posix_procs_probe(&qemu::VIRT_EL2)?;
    posix_map_on(&qemu::VIRT_EL2)?;
    posix_interrupt_on(false, Some(&qemu::VIRT_EL2))
}

fn posix_map_probe() -> Result<(), String> {
    posix_map_on(&qemu::VIRT)
}

fn posix_map_on(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    let kernel = probe_kernel(&POSIX_MAP_PROGRAMS)?;
    let image = build_boot_image("boot-posix-map.img", &POSIX_MAP_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(180),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    for marker in [
        "posix-map: mprotect, munmap and faults ok",
        "posix-map: shared memory, files and shm ok",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    Ok(())
}

/// `cargo xtask posix-map big`: the probe of the room that grows to 1 GiB
/// for the fork child of the probe, which the grant of the process service gives 320 MiB, on 1 GiB of memory (#598).
fn posix_map_big_probe() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    let kernel = probe_kernel(&POSIX_MAP_BIG_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-map-big.img",
        &POSIX_MAP_BIG_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT_1G, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(600),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    qemu::expect_marker(&outcome, "posix-map: big room ok")?;
    for line in outcome
        .lines
        .iter()
        .filter(|l| l.starts_with("posix-map: big:"))
    {
        println!("{line}");
    }
    Ok(())
}

/// The dynamic programs of tests/posix-so on libc.so, started by a static
/// one: the library from the table of images, the vector, the constructors
/// and destructors, `fork` and `exec`, the programs the loader refuses.
fn posix_so_probe() -> Result<(), String> {
    posix_so_run(false, false)
}

/// The loader that puts libc.so's TLS over the program's: the dynamic programs
/// with thread-locals fail, and no other check of the probe does.
fn posix_so_tls_break() -> Result<(), String> {
    libc_so()?;
    busybox_build()?;
    let kernel = probe_kernel(&POSIX_SO_TLS_BREAK_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-so.img",
        &POSIX_SO_TLS_BREAK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(180),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    for name in ["so-tls", "so-tbss"] {
        qemu::expect_marker(&outcome, &format!("posix-so: {name} failed:"))?;
    }
    qemu::expect_marker(&outcome, "posix-so: failed checks, bits 32768")?;
    println!("posix-so tls-break: the programs with thread-locals failed, as they must");
    Ok(())
}

/// libc.so built without the mark of two static TLS templates (`STAFETO_BREAK_TLS_MARK`): the
/// loader refuses every program with thread-locals with ENOEXEC and says why, and no other check of
/// the probe fails. Then libc.so is built again as it was.
fn posix_so_tls_mark() -> Result<(), String> {
    libc_so()?;
    busybox_build()?;
    let build = |broken: bool| {
        let mut script = build_script(root().join("tools/build-libc-so.py"));
        script.arg("build");
        if broken {
            script.env("STAFETO_BREAK_TLS_MARK", "1");
        }
        run_cmd(&mut script)
    };
    build(true)?;
    let outcome = (|| {
        let kernel = probe_kernel(&POSIX_SO_PROGRAMS)?;
        let image = build_boot_image("boot-posix-so.img", &POSIX_SO_PROGRAMS, BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        run_until(
            cmd,
            Duration::from_secs(180),
            Some("init: posix-procs ended:"),
            &kernel.elf,
        )
    })();
    build(false)?;
    let outcome = outcome?;
    qemu::expect_marker(&outcome, "posix: exec: libc.so has no static TLS")?;
    for name in ["so-tls", "so-tbss", "so-tls-rs"] {
        qemu::expect_marker(
            &outcome,
            &format!("posix-so: {name} failed: posix_spawn 8,"),
        )?;
    }
    qemu::expect_marker(&outcome, "posix-so: failed checks, bits 32768")?;
    println!("posix-so tls-mark: the programs with thread-locals were refused, as they must");
    Ok(())
}

fn posix_so_run(icount: bool, steps: bool) -> Result<(), String> {
    libc_so()?;
    busybox_build()?;
    let kernel = probe_kernel(if steps {
        &POSIX_SO_STEPS_PROGRAMS
    } else {
        &POSIX_SO_PROGRAMS
    })?;
    let image = build_boot_image(
        "boot-posix-so.img",
        if steps {
            &POSIX_SO_STEPS_PROGRAMS
        } else {
            &POSIX_SO_PROGRAMS
        },
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    if icount {
        cmd.args(qemu::ICOUNT);
    }
    let outcome = run_until(
        cmd,
        Duration::from_secs(if icount { 600 } else { 180 }),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    qemu::expect_marker(&outcome, "posix-so: dynamic programs on libc.so ok")?;
    check_loader_stack(&outcome.lines)?;
    for line in outcome
        .lines
        .iter()
        .filter(|l| l.contains("spawn to main") || l.starts_with("loader dynamic:"))
    {
        println!("{line}");
    }
    Ok(())
}

fn posix_resources_probe() -> Result<(), String> {
    let outcome = posix_resources_run("boot-posix-resources.img", &[], false)?;
    for marker in [
        "posix-resources: accounts and supplementary groups ok",
        "posix-resources: NOFILE allocation and inherited limits ok",
        "posix-resources: FSIZE writes append and SIGXFSZ ok",
        "posix-resources: MEMLOCK through fork, spawn and exec ok",
        "posix-resources: fexecve exact inode offset and CLOEXEC ok",
        "posix-resources: F6 link limit and integer base ok",
        "posix-resources: F6 metadata statvfs and PATH ok",
        "posix-resources: ARG_MAX 131072 and NGROUPS_MAX 32 ok",
        "posix-resources: pathnames of 4000 bytes ok",
        "posix-resources: links, real IDs, descriptors and PATH with long pathnames ok",
        "posix-resources: main stack of 1 MiB ok",
        "posix-resources: ABI boundaries ok",
    ] {
        qemu::expect_marker(&outcome, marker)?;
    }
    Ok(())
}

/// `cargo xtask posix-resources breaks`: the probe on a layer with `break-setgroups-16` (setgroups
/// refuses more than 16 groups) stops at the row of the 32 groups, and with `break-arg-max-64k` (a
/// spawn or exec refuses more than 64 KiB of arguments) at the row of 120 KiB of arguments, with
/// `break-long-walk` (the funnel returns the first ENAMETOOLONG) at the row of a long pathname and
/// with `break-long-dotdot` (`..` applied to the text before the links) at the row of the dots, with
/// `break-stack-hot` (a main thread that goes to SCHED_FIFO keeps its stack lazy) at the row of the
/// FIFO stack and with `break-data-all-lazy` (RLIMIT_DATA subtracts the missing pages of every lazy
/// object) at the row of the data limit, with `break-mlock-no-commit` (mlock leaves lazy pages without
/// frames) at the row of mlock and with `break-start-ignores-commit` (a start in SCHED_FIFO goes on without
/// the frames of its stack) at the row of the failed start.
fn posix_resources_breaks(part: usize) -> Result<(), String> {
    // Each part boots an image of its own name, so that the parts run beside each other.
    let image = POSIX_RESOURCES_BREAK_IMAGES[part];
    const LIMITS_OK: &str = "posix-resources: ARG_MAX 131072 and NGROUPS_MAX 32 ok";
    const PATHS_OK: &str = "posix-resources: pathnames of 4000 bytes ok";
    const MORE_OK: &str =
        "posix-resources: links, real IDs, descriptors and PATH with long pathnames ok";
    const STACK_OK: &str = "posix-resources: main stack of 1 MiB ok";
    // A start in SCHED_FIFO whose stack cannot get its frames fails (the probe's hook says so).
    if part == 0 {
        let outcome = posix_resources_run(image, &["probe-start-commit-fails"], false)?;
        qemu::expect_marker(&outcome, STACK_OK)?;
        println!(
            "posix-resources breaks: a start in SCHED_FIFO with no frames for the stack fails"
        );
    }
    let breaks = [
        (
            "break-setgroups-16",
            "posix-resources: 32 groups: set, 33 is EINVAL, fork, spawn, exec and the RAM file system's access check failed",
            LIMITS_OK,
        ),
        (
            "break-arg-max-64k",
            "posix-resources: 120 KiB of arguments through posix_spawn failed",
            LIMITS_OK,
        ),
        (
            "break-long-walk",
            "posix-resources: open with O_CREAT of a 4000-byte pathname failed",
            PATHS_OK,
        ),
        (
            "break-long-dotdot",
            "posix-resources: a path spelled with many .. goes through a missing directory failed",
            PATHS_OK,
        ),
        (
            "break-long-real",
            "posix-resources: access of a long pathname checks the directories with the real IDs failed",
            MORE_OK,
        ),
        (
            "break-stack-hot",
            "posix-resources: main stack: SCHED_FIFO set, no touch after it failed",
            STACK_OK,
        ),
        (
            "break-data-all-lazy",
            "posix-resources: main stack: RLIMIT_DATA counts none of its pages failed",
            STACK_OK,
        ),
        (
            "break-mlock-no-commit",
            "posix-resources: main stack: mlock takes the frames of the range, EAGAIN with the quota spent failed",
            STACK_OK,
        ),
        (
            "break-start-ignores-commit",
            "posix-resources: main stack: a start in SCHED_FIFO without frames for the stack fails failed",
            STACK_OK,
        ),
    ];
    let of_part = breaks
        .iter()
        .enumerate()
        .filter(|(at, _)| at % POSIX_RESOURCES_BREAK_PARTS == part);
    for (_, &(feature, row, ok)) in of_part {
        let features: &'static [&'static str] = Box::leak(Box::new([feature]));
        let outcome = posix_resources_run(image, features, true)?;
        let caught = outcome.lines.iter().any(|l| l.contains(row));
        let finished = outcome.lines.iter().any(|l| l.contains(ok));
        if !caught || finished {
            return Err(format!(
                "posix-resources breaks: {feature} was not caught by its row"
            ));
        }
        println!("posix-resources breaks: {feature} is caught by its row");
    }
    // The host tests of the pure walk fail with `..` applied to the text.
    if part + 1 != POSIX_RESOURCES_BREAK_PARTS {
        return Ok(());
    }
    caught::host_break(
        &["-p", "posix-path", "--features", "break-long-dotdot"],
        "shorten_tests::dot_dot_after_a_link_is_the_physical_parent",
        "assertion `left == right` failed",
    )?;
    println!("posix-resources breaks: break-long-dotdot fails the host tests of posix-path");
    Ok(())
}

/// The images of the parts of the breaks of `posix-resources` (their files: `rootfs::twin`).
pub(crate) const POSIX_RESOURCES_BREAK_IMAGES: [&str; 3] = [
    "boot-posix-resources-breaks-1.img",
    "boot-posix-resources-breaks-2.img",
    "boot-posix-resources-breaks-3.img",
];

/// The jobs the breaks of `posix-resources` are dealt into.
const POSIX_RESOURCES_BREAK_PARTS: usize = 3;

fn posix_resources_run(
    image_name: &'static str,
    extra: &'static [&'static str],
    broken: bool,
) -> Result<qemu::Outcome, String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    busybox_build()?;
    let programs: &'static [ImageProgram] = if extra.is_empty() {
        &POSIX_RESOURCES_PROGRAMS
    } else {
        let mut programs = POSIX_RESOURCES_PROGRAMS;
        programs[5].3 = extra;
        Box::leak(Box::new(programs))
    };
    let image = build_boot_image(image_name, programs, BOOT_PROFILE)?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    if !broken {
        qemu::expect_marker(
            &outcome,
            "init: posix-procs ended: exit code 0, not restarted",
        )?;
    }
    Ok(outcome)
}

fn posix_sync_probe() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    let kernel = probe_kernel(&POSIX_SYNC_PROGRAMS)?;
    let image = build_boot_image("boot-posix-sync.img", &POSIX_SYNC_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    qemu::expect_marker(
        &outcome,
        "posix-sync: descriptor types and RAM completion ok",
    )?;
    qemu::expect_marker(
        &outcome,
        "posix-sync: 32 held I/O loans preserve sync success",
    )?;
    qemu::expect_marker(&outcome, "posix-sync: deferred cancellation points ok")?;
    qemu::expect_marker(&outcome, "posix-sync: the main stack of 900 KiB ok")?;
    Ok(())
}

fn posix_spawn_churn_probe(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_SPAWN_CHURN_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-spawn-churn.img",
        &POSIX_SPAWN_CHURN_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    qemu::expect_marker(
        &outcome,
        "posix-procs: spawn churn: 1100 children reaped with fresh full PIDs",
    )?;
    Ok(())
}

/// The share of thread numbers of the process service (kernel spec 7.5,
/// #354): the probe of POSIX processes in its role `shares` makes threads
/// until pthread_create says EAGAIN, finds fork and posix_spawn refused with
/// EAGAIN meanwhile and a file still read through the RAM service, and finds
/// fork working again once the threads ended.
fn posix_shares_probe(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_SHARES_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-shares.img",
        &POSIX_SHARES_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let outcome = run_until(
        cmd,
        Duration::from_secs(60),
        Some("init: posix-procs ended:"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &outcome,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    qemu::expect_marker(
        &outcome,
        "posix-procs: shares: EAGAIN at the share, fork and spawn refused, a file read, fork again",
    )?;
    Ok(())
}

fn posix_procs_count(args: &[String]) -> Result<usize, String> {
    match args {
        [] => Ok(1),
        [flag, count] if flag == "--repeat" => count
            .parse::<usize>()
            .ok()
            .filter(|count| (1..=50).contains(count))
            .ok_or_else(|| "posix-procs --repeat expects 1..50".into()),
        _ => Err(
            "usage: posix-procs [--repeat N | kept-break | clock-break | fork-stop-break | deferred-stop-break | fork-lock-break]"
                .into(),
        ),
    }
}

/// `cargo xtask posix-procs kept-break`: the probe on a process service that keeps one handle of
/// each child's process (`break-child-kept`). The shells stay, the second crowd of children takes
/// new pages, and the check of the pool after it fails; the run ends at that line.
fn posix_procs_kept_break(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_NAMES_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-procs-kept.img",
        &POSIX_KEPT_CHILD_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let failed = run.expect_line(
        "the check of the pool after the second crowd to fail",
        |line| line.starts_with("posix-procs: the pool after the second crowd gave 0"),
        PROCS_TIMEOUT,
    );
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    failed.map(|_| println!("posix-procs kept-break: break-child-kept is caught"))
}

/// `cargo xtask posix-procs clock-break`: a process clock that stands still ends the work of
/// the stage accounts at its bound in wall time and fails the check by its name.
fn posix_procs_clock_break(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_CLOCK_BREAK_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-procs-clock.img",
        &POSIX_CLOCK_BREAK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let failed = run.expect_line(
        "the check of the process clock to fail",
        |line| {
            line == "posix-procs: the process clock ran 20 ms of work within 10 s gave 0 (Success), expected 1"
        },
        PROCS_TIMEOUT,
    );
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    failed.map(|_| println!("posix-procs clock-break: clock-stands is caught"))
}

/// `cargo xtask posix-procs fork-stop-break`: on two CPUs, a stop that reads a waiter before it
/// asks for the waiter's entry leaves the child of the fork on a held lock of the layer; the role
/// forkstop finds it (`break-fork-late-ask`, #1289).
fn posix_procs_fork_stop_break(machine: &qemu::Machine) -> Result<(), String> {
    posix_procs_fork_break(
        machine,
        "boot-posix-procs-fork-stop.img",
        &POSIX_FORK_STOP_BREAK_PROGRAMS,
        "posix-procs: fork stop: the child stands on a held lock",
        "posix-procs fork-stop-break: break-fork-late-ask is caught",
    )
}

/// `cargo xtask posix-procs fork-lock-break`: on two CPUs, a call on a file lock outside a
/// section of the layer takes the lock of the files while a fork copies the memory; the role
/// forklock finds the child on it (`break-fork-lock-call`, #1359).
fn posix_procs_fork_lock_break(machine: &qemu::Machine) -> Result<(), String> {
    posix_procs_fork_break(
        machine,
        "boot-posix-procs-fork-lock.img",
        &POSIX_FORK_LOCK_BREAK_PROGRAMS,
        "posix-procs: fork lock: the child stands on the lock of the files",
        "posix-procs fork-lock-break: break-fork-lock-call is caught",
    )
}

/// One broken image of posix-procs on two CPUs, run to the line that shows the break.
fn posix_procs_fork_break(
    machine: &qemu::Machine,
    name: &'static str,
    programs: &'static [ImageProgram],
    line: &str,
    caught: &str,
) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(name, programs, BOOT_PROFILE)?;
    qemu::on_cpus(2, || {
        let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
        let failed = run.expect_line(
            "the child of the fork to stand on a held lock",
            |seen| seen == line,
            PROCS_TIMEOUT,
        );
        let outcome = run.stop();
        symbolize::backtrace(&outcome.lines, &kernel.elf);
        failed.map(|_| println!("{caught}"))
    })
}

/// `cargo xtask posix-procs deferred-stop-break`: a delivery that defers the
/// entries and then asks the process service never gets its answer once a
/// request of an entry is pending; in the role deferredstop the counter of
/// repeated calls stops the child (`break-delivery-send-defers`).
fn posix_procs_deferred_stop_break(machine: &qemu::Machine) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    let kernel = probe_kernel(&POSIX_DEFERRED_STOP_BREAK_PROGRAMS)?;
    let image = build_boot_image(
        "boot-posix-procs-deferred-stop.img",
        &POSIX_DEFERRED_STOP_BREAK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let failed = run.expect_line(
        "the counter to stop the child that repeats its request",
        |line| line == "a call was asked again 1000 times under deferred entries",
        PROCS_TIMEOUT,
    );
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    failed
        .map(|_| println!("posix-procs deferred-stop-break: break-delivery-send-defers is caught"))
}

/// `cargo xtask posix-procs free`: the `free` level of a record holds its threads, those of its
/// children of fork and of spawn, and of the images after exec; a process service that passes no
/// `free` on is caught.
fn posix_procs_free(machine: &qemu::Machine) -> Result<(), String> {
    const WANT: [&str; 6] = [
        "record base 32 priority 30",
        "spawn base 32 priority 30",
        "fork base 32 priority 30",
        "fork-exec base 32 priority 30",
        "lowered base 20 priority 20",
        "exec base 32 priority 30",
    ];
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    for (name, programs, broken) in [
        ("boot-posix-procs-free.img", &POSIX_FREE_PROGRAMS, false),
        (
            "boot-posix-procs-free-break.img",
            &POSIX_FREE_BREAK_PROGRAMS,
            true,
        ),
    ] {
        let kernel = probe_kernel(programs)?;
        let image = build_boot_image(name, programs, BOOT_PROFILE)?;
        let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
        let done = run.expect_line(
            "the image after the exec of the record",
            |line| line == "posix-procs: free: done",
            PROCS_TIMEOUT,
        );
        let outcome = run.stop();
        symbolize::backtrace(&outcome.lines, &kernel.elf);
        done?;
        let got: Vec<&str> = outcome
            .lines
            .iter()
            .filter_map(|l| l.strip_prefix("posix-procs: free: "))
            .filter(|l| *l != "done")
            .collect();
        if !broken {
            if got != WANT {
                return Err(format!("posix-procs free: {got:?}, expected {WANT:?}"));
            }
            println!("posix-procs free: {got:?}: ok");
        } else {
            // The record keeps its own level; each path through the service runs at its base.
            const BROKEN: [&str; 4] = [
                "spawn base 32 priority 32",
                "fork base 32 priority 32",
                "fork-exec base 32 priority 32",
                "exec base 32 priority 32",
            ];
            if !got.contains(&WANT[0]) || BROKEN.iter().any(|w| !got.contains(w)) {
                return Err(format!("posix-procs free: the break is missed: {got:?}"));
            }
            println!("posix-procs free: break-child-free is caught: {got:?}");
        }
    }
    Ok(())
}

fn posix_procs_probe(machine: &qemu::Machine) -> Result<(), String> {
    posix_procs_repeat(machine, 1)
}

fn process_repeat_each(
    count: usize,
    mut run: impl FnMut(usize) -> Result<(), String>,
) -> Result<(), String> {
    for iteration in 1..=count {
        run(iteration).map_err(|error| format!("posix-procs run {iteration}/{count}: {error}"))?;
    }
    Ok(())
}

fn posix_procs_repeat(machine: &qemu::Machine, count: usize) -> Result<(), String> {
    let load = match std::env::var_os("STAFETO_PROCS_LOAD") {
        None => 0,
        Some(value) => value
            .to_str()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n <= 16)
            .ok_or("STAFETO_PROCS_LOAD must be 0..16")?,
    };
    relibc()?;
    // BusyBox is /bin/ls of the image's files (5c).
    run_cmd(&mut build_script(root().join("tools/build-busybox.py")))?;
    // STAFETO_READY_GAP: the kernel waits inside every removal of a thread
    // from a ready queue, which widens the window of a CPU that reads the
    // link of a thread of another CPU (#438).
    // The diagnostic kernel `ReadyGap` keeps no pieces: POSIX_NAMES_PROGRAMS has no console
    // service, so a record of another writer can cut a line of that run. The plain run takes
    // the rule.
    let kernel = if std::env::var_os("STAFETO_READY_GAP").is_some() {
        build(Variant::ReadyGap)?
    } else {
        probe_kernel(&POSIX_NAMES_PROGRAMS)?
    };
    let image = build_boot_image("boot-posix-procs.img", &POSIX_NAMES_PROGRAMS, BOOT_PROFILE)?;
    let directory = if count > 1 {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "stafeto-posix-procs-{}-{stamp}",
            crate::unique_id()
        ));
        std::fs::create_dir(&path).map_err(|error| error.to_string())?;
        println!("posix-procs repeated console logs: {}", path.display());
        Some(path)
    } else {
        None
    };
    process_repeat_each(count, |iteration| {
        let started = std::time::Instant::now();
        let (outcome, ended) = match with_procs_load(load, || {
            posix_procs_prebuilt(machine, &kernel, &image)
        }) {
            Ok(result) => result,
            Err(error) => {
                if let Some(directory) = &directory {
                    let path = directory.join(format!("run-{iteration:02}.log"));
                    std::fs::write(
                        &path,
                        format!("runner: iteration={iteration}/{count} seconds={:.3} QEMU start failed: {error}\n", started.elapsed().as_secs_f64()),
                    ).map_err(|write_error| format!("{}: {write_error}", path.display()))?;
                }
                return Err(error);
            }
        };
        let verdict = ended.and_then(|()| posix_procs_verdict(&outcome));
        let seconds = started.elapsed().as_secs_f64();
        if let Some(directory) = &directory {
            let path = directory.join(format!("run-{iteration:02}.log"));
            let mut text = outcome.lines.join("\n");
            text.push_str(&format!("\nrunner: iteration={iteration}/{count} seconds={seconds:.3} qemu_status={:?} verdict={verdict:?}\n", outcome.status));
            std::fs::write(&path, text).map_err(|error| format!("{}: {error}", path.display()))?;
        }
        let last = outcome
            .lines
            .iter()
            .rev()
            .find(|line| line.contains("fork trace") || line.starts_with("posix-procs: stage"));
        println!(
            "posix-procs run {iteration}/{count}: {seconds:.3}s, QEMU {:?}, last stage {last:?}, {verdict:?}",
            outcome.status
        );
        verdict
    })
}

// Scoped host contention for #979. Dropping the senders stops every
// worker even if starting QEMU fails or the probe unwinds.
fn with_procs_load<T>(count: usize, run: impl FnOnce() -> T) -> T {
    if count == 0 {
        return run();
    }
    std::thread::scope(|scope| {
        let mut stops = Vec::new();
        for _ in 0..count {
            let (stop, receiver) = std::sync::mpsc::channel::<()>();
            stops.push(stop);
            scope.spawn(move || {
                while receiver.try_recv() == Err(std::sync::mpsc::TryRecvError::Empty) {
                    for _ in 0..1024 {
                        std::hint::spin_loop();
                    }
                }
            });
        }
        println!("posix-procs: {count} host load threads");
        run()
    })
}

fn posix_procs_prebuilt(
    machine: &qemu::Machine,
    kernel: &Artifacts,
    image: &Path,
) -> Result<(qemu::Outcome, Result<(), String>), String> {
    let mut cmd = qemu::command(machine, &kernel.image, Some(image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    // The probe is the table's only record: its end is init's line, and
    // its children are processes of the service that init never hears of.
    // It ends in an exec (stage 10) of the role that exits with 42: init
    // reports the new image's end. The authenticated component proofs add
    // bounded IPC rounds across this large spawn/fork/exec scenario.
    let ended = run
        .expect_line(
            "the POSIX process probe to exit",
            |line| line.starts_with("init: posix-procs ended:"),
            if qemu::cpus() > 1 {
                PROCS_SMP_TIMEOUT
            } else {
                PROCS_TIMEOUT
            },
        )
        .and_then(|line| {
            if line == "init: posix-procs ended: exit code 42, not restarted" {
                Ok(())
            } else {
                Err(format!("the POSIX process probe failed: {line}"))
            }
        });
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    Ok((outcome, ended))
}

fn posix_procs_verdict(outcome: &qemu::Outcome) -> Result<(), String> {
    qemu::expect_marker(outcome, "posix-procs: names ok")?;
    qemu::expect_marker(outcome, "posix-procs: the names of posix_spawn ok")?;
    qemu::expect_marker(outcome, "posix-procs: dup3 with O_CLOFORK across fork ok")?;
    qemu::expect_marker(
        outcome,
        "posix-procs: faults: sigaltstack, SA_ONSTACK, classes of faults, nesting ok",
    )?;
    qemu::expect_marker(
        outcome,
        "posix-procs: timers: sigqueue, timers, alarm, itimer, clock ok",
    )?;
    qemu::expect_marker(
        outcome,
        "posix-procs: libc: exit, fclose, exec of scripts, fork locks, atomics, memory streams ok",
    )?;
    qemu::expect_marker(outcome, "posix-procs: ok")?;
    qemu::expect_marker(outcome, "posix-procs: the last image ran")?;
    qemu::expect_marker(outcome, "posix-procs: orphan saw ppid 1")?;
    // The first goal of 5c: /bin/ls from a file lists the complete /etc
    // directory from both a spawn and an exec.
    let listings = outcome
        .lines
        .iter()
        .filter(|line| {
            let names: Vec<_> = line.split_whitespace().collect();
            names.len() == 4
                && ["motd", "passwd", "group", "shadow"]
                    .iter()
                    .all(|name| names.contains(name))
        })
        .count();
    if listings < 2 {
        return Err("ls of /etc printed the four account-file names fewer than twice".into());
    }
    check_process_memory_reserve(&outcome.lines)?;
    // The new image of an exec whose old image ended first never runs.
    if outcome
        .lines
        .iter()
        .any(|l| l.contains("the image of a dead exec ran"))
    {
        return Err("an exec ran after its old image ended".into());
    }
    // The old image of an exec ends at ExecCommit.
    if outcome
        .lines
        .iter()
        .any(|l| l.contains("the old image lived past ExecCommit"))
    {
        return Err("an old image lived past its ExecCommit".into());
    }
    if outcome
        .lines
        .iter()
        .any(|l| l.contains("the old image set the clock"))
    {
        return Err("an old image set the clock with its record's new rights".into());
    }
    for marker in [
        // The pipe service (5e) registered with init.
        "pipe: ready",
        "posix-procs: a child inherits the mask and SIG_IGN",
        "posix-procs: a thread took SIGUSR1 after main left",
        "posix-procs: the last thread ran atexit",
        // Stage 7 (5c): ls of /etc from a file, argv and envp, set-ID.
        "posix-process: loader ready",
        "posix-procs: ls of /etc ended with 0",
        "posix-procs: args 4 [one two] [three] X=1",
        "posix-procs: setid uid 65534 euid 0 secure 1 fd 3",
        "posix-procs: nobody uid 65534 euid 65534",
        // Stage 8: the file actions' current directory.
        "posix-procs: the child's directory is /bin",
        // Stage 9: exec keeps the PID.
        "posix-procs: after exec pid",
        // The memory map of a program from a file (5d).
        "posix-procs: memory map ",
        // fork's copy (5d).
        "posix-procs: a bare fork copied the parent",
        "posix-procs: fork with the layer bound",
        "posix-procs: a forked child execs ls",
        "posix-procs: ash -c ran /bin/ls",
        "posix-procs: 40 forks of a parent with six threads",
        "posix-procs: a wait survives a park of a stop",
        "posix-procs: a park with a request pending blocks",
        "posix-procs: a fork stops a thread that waits for the table of threads",
        "posix-procs: an exec stops a process whose fork waits for the allocator",
        "posix-procs: an exec stops a process whose fork waits for the functions of exit",
        "posix-procs: an exec stops a process that makes a thread while the allocator is held",
        // Pipes (5e): within a process and across fork.
        "posix-procs: pipes within a process and across fork",
        // The signals of the shell and setpgid of a child of fork (5e).
        "posix-procs: shell signals and setpgid of a child",
        // /dev/null (5e): 1 MiB written, nothing kept.
        "posix-procs: /dev/null drops 1 MiB",
        // Across spawn, fork and exec: cat on two pipes, the ends' numbers,
        // the waiters of an old image, the loader's refusal, ash's pipeline.
        "posix-procs: ash -c ran ls | cat",
        "posix-procs: pipes across spawn and exec",
    ] {
        qemu::expect_marker(outcome, marker)?;
    }
    let number = |prefix: &str| -> Result<Vec<i64>, String> {
        let line = outcome
            .lines
            .iter()
            .find_map(|l| l.trim_end().strip_prefix(prefix))
            .ok_or_else(|| format!("no line {prefix:?}"))?;
        line.split(|c: char| !c.is_ascii_digit())
            .filter(|w| !w.is_empty())
            .map(|w| w.parse().map_err(|e| format!("{line:?}: {e}")))
            .collect()
    };
    let parent = number("posix-procs: parent ")?;
    let child = number("posix-procs: child ")?;
    // "parent P spawned C" and "child C of P".
    if parent.len() != 2 || child != [parent[1], parent[0]] || parent[0] < 256 {
        return Err(format!(
            "the child says {child:?}, the parent {parent:?}: no child of that parent"
        ));
    }
    println!("C POSIX process probe passed: posix_spawn and exec from files");
    Ok(())
}

/// The most the own part of a Vouch or a RetainedLoader may take, in ticks
/// under -icount. Seen with 128 and 248 children: Vouch 4,849 to 5,636,
/// RetainedLoader 4,798 to 6,013; preemption by holders of the lock at level
/// 31 adds noise of up to 1,200 ticks to either. 8,000 is a third over the
/// largest, and a walk over the entries costing more than about 13 ticks an
/// entry with 248 children fails it (5b's Vouch took 539 ticks an entry).
const VOUCH_TICKS_MAX: u64 = 8_000;

/// Term B of the blocking of every level, in ticks under -icount: the
/// budget the response-time analysis gives the kernel and every step of a
/// service is compared with. The number is the longest row of the `B on`
/// line of `kernel_tests` (icount build) at 637d3a6, which lowered it from
/// 20 538; the kernel has run under KERNEL_B_MAX since the stage Handles
/// went by half chunks, so the room between them belongs to the services.
/// The budget of the services' steps. `kernel_tests` fails above
/// `KERNEL_B_MAX`; only the tests inside the kernel and tests/posix-tty
/// print their numbers.
const TERM_B: u64 = 20_410;

/// The stack of the main thread of the layer service. The frame of `main` holds the table of its
/// sessions (192 records with their identities), the tables of its descriptions, of its jobs and
/// of its copies, and not the `Core`, which stands in a static (#905): the frame is about 97 KiB
/// where it was 199 KiB with two copies of the `Core`. The stack holds the frame at its ceiling
/// (`disasm::LAYERD_FRAME_MAX`, which every image build checks) and the room for the calls below
/// it (`disasm::LAYERD_BELOW_MAIN`); a test holds the sum.
pub(crate) const LAYERD_STACK_SIZE: u32 = 256 * 1024;

/// The bound on the kernel itself: the longest row of the `B on` line of
/// `kernel_tests` (icount build) may not pass it. The longest paths at
/// the time are first_map (16 738 on 512M) and release (16 060 on 2G);
/// growth up to the bound goes unremarked, beyond it needs a decision
/// (another split, or a higher bound with the reason written down), so
/// that the kernel cannot spend the room TERM_B promises the services.
const KERNEL_B_MAX: u64 = 18_000;
const _: () = assert!(KERNEL_B_MAX < TERM_B);

/// The guards of the paths epoch 2 made shorter, in ticks under -icount on
/// the normal build (`init_tests`, row `null` of `normal build`), on the
/// test build (`kernel_tests`, row `threads_ready` of `teardown portions`)
/// and on the benchmark's image (`rtbench --short --icount`, the `min` of
/// the three `s5_*` rows: the whole path of `pthread_kill` to the handler
/// of the target, in instructions). The first two sit four ticks above the
/// measure at the end of epoch 2 (262 and 12 764); a higher number needs a
/// decision with its reason written down.
///
/// The third is a guard against a path that grows by accident, and the
/// requirement of S5 is the p50 in ticks of the counter on HVF and on VZ
/// (`rtbench_check::S5_P50_MAX_TICKS`, the sessions of `rtbench-check`). The
/// guard stands 10 % above the measure (2 759 at cacfad79, so 3 035; the
/// measure was 2 754 at the end of epoch 2, 2 756 at e0c670e, when the
/// distributor saved the flags twice, and 2 562 at 4f3c7d0): a margin of
/// eleven ticks fails with the first change to the path of a signal, and
/// a guard that fires at once says nothing of the requirement. A path that
/// grows past the 10 % is a decision of the realtime reviewer; one that
/// grows by less is read in the p50 of the sessions.
///
/// `S4_ICOUNT_MAX` guards the row `s4_dup_close` of the same run: the
/// `min` of the dup and close of a descriptor of a file, in instructions.
/// The close of a descriptor that another keeps costs no message to the
/// service while the process holds no record lock; the guard is 1.25 times
/// the 2 783 instructions of 0c13427a (3 478), 3 110 at cacfad79 with
/// that close (10 % room), and 18 278 before it.
///
/// `THREADS_READY_MAX` 12 768 -> 12 896 (F13, K1): the scheduler charges the
/// stint of a thread to its process as the thread ends (one read of the
/// counter and one addition), 12 892 measured; that is one tick for each of
/// the 128 threads of the portion, the cost the CPU time of a process
/// (`getrusage`, `times`) needs.
///
/// `OBJ_HOLD_MAX` 6 000 -> 4 000 (SMP stage 4): mem_map checks the mappings
/// and the threads of the process in a section and enters the entry in the
/// next, which begins only if nothing joined the process between
/// (`maps::epoch`): 5 724 -> 2 939; process_create gives the lock back
/// between the child and its first entries: 4 598 -> 2 957; the stage Space
/// reads the entries of a table with no lock and takes it for the table that
/// goes back: 4 099 -> 3 927; the continuation of a process whose gate
/// opened unparks its 64 threads in sections of 16 (`control::portion`):
/// 4 112 -> 1 100. The longest hold is now MemUnmap, 2 957.
///
/// `THREADS_READY_MAX` 10 833 -> 12 289 (SMP stage 4): a thread of another
/// CPU leaves the scheduler by a command, so `sched::exit` reads where the
/// thread runs and what it was asked, marks its end for the CPUs that read it
/// (`thread::mark_ended`), and each portion first looks at the gate wave
/// (`control::gate_seen`): 26 instructions a thread, 1 452 for the 56 of
/// the portion; the reviewer of the kernel decides whether it stays.
///
/// `THREADS_READY_MAX` 12 289 -> 12 531 (SMP stage 4, review of the commands):
/// the CPU's own end of a thread asks whether commands are on their way to
/// it (`cmd::pending`) and, when one is, leaves the kernel's reference and
/// the number to the command EXIT; the serve functions look at where the
/// number's arguments stand under OBJ. 12 527 measured, 336 instructions
/// over the 12 191 of the commit before: 5 a thread for the 64 of the
/// portion. The reviewer of the kernel decides whether it stays.
///
/// `THREADS_READY_MAX` 12 531 -> 13 119 (SMP stage 5, the lock of the cleanup
/// queue): the queue of a CPU takes a spin lock for a push outside a section
/// under `OBJ` and for each portion, so that the raise and the removal of an
/// item by a section on another CPU cannot meet them; 7 instructions in the
/// push of each of the 64 threads of the portion. 13 115 measured. The
/// reviewer of the kernel decides whether it stays.
/// `THREADS_READY_MAX` 13 119 -> 13 197 (audit 6, rv6.7): the lock of the
/// cleanup queue is a ticket lock, so that a CPU waits only for the holds of
/// the CPUs ahead of it; its take and its release are some instructions
/// longer than the swap, about one a thread of the portion. 13 193
/// measured. The reviewer of the kernel decides whether it stays.
///
/// `THREADS_READY_MAX` 13 197 -> 13 243 (OBJ step, part 1): `obj::acquire` is
/// a function of its own (`#[inline(never)]`, so that `wcet bound` finds the
/// takes), 4 to 5 instructions more on a take, and the portion of 64
/// threads takes `OBJ` nine times; 13 239 measured, 42 over. The reviewer of
/// the kernel decides whether it stays; part 2 of the step makes the portion
/// one take and sets the guard anew.
///
/// `THREADS_READY_MAX` 13 243 -> 13 254 (OBJ step, part 2, task 2.1): the
/// source of the path did not change; `cleanup::portion` now holds the new
/// `memory::clean` and the compiler laid it out again, 11 instructions more
/// on the portion of 64 threads (13 254 measured). Task 2.2 makes the portion
/// one take and sets the guard anew.
///
/// `THREADS_READY_MAX` 13 254 -> 2 909 (OBJ step, part 2, task 2.2): the
/// portion of the stage Threads is 12 units (it was 56) and takes `OBJ`
/// once, with the check of the gate; the row measures that portion of 64
/// ready threads, 2 905 instructions, and the guard keeps the 4 of rule 4
/// above it.
///
/// `THREADS_READY_MAX` 2 909 -> 3 022 (SMP step 3, #438): the row measures
/// one portion of the stage Threads, `sched::exit` for 12 ready threads.
/// `sched::exit` takes a thread off the ring of the parked threads only
/// when the thread belongs to the CPU of the call, since the link of a
/// thread belongs to its CPU; the test of where it runs, and the order of
/// the two tests of `is_parked_listed`, make the compiler lay the function
/// out anew: 3 015 measured, 108 over the 2 907 before, about 9
/// instructions a thread. The wait that `control::drop_wait` closes lies in
/// `teardown::begin`, in the call that ends the process (the row
/// `end_call`), outside this portion. The path of a thread that is ready
/// stays one take of `OBJ`.
/// `THREADS_READY_MAX` 3 022 -> 3 115 (#354, thread number shares): the end
/// of a thread gives its number back to the share of its process's payer
/// (`give_number`: the process, the payer, one subtraction), 8 instructions
/// a thread for the 12 of the portion; 3 111 measured, 96 over the 3 015
/// before. The path of a thread that is ready stays one take of `OBJ`.
/// `THREADS_READY_MAX` 3 115 -> 3 200 (time budgets, stages 1 and 2; review: 3 250 -> 3 200): the end
/// of a thread looks at its budget (`sched::exit` reads where the budget is,
/// the scheduler lets it go, `budget::unbound` drops the binding's reference
/// when there is one) and the scheduler's `exit` leaves the budget's event
/// and rules with the thread; 3 176 measured, 132 over the 3 044 before, 11
/// instructions a thread for the 12 of the portion. The path of a thread
/// that is ready stays one take of `OBJ`. The reviewer of the kernel decides
/// whether it stays.
/// `THREADS_READY_MAX` 3 200 -> `THREADS_MAX` 3 500 (#1321): the limit no longer follows the
/// measure. A portion of the stage Threads is one section under `OBJ`, which the rule for the
/// size of a portion holds to 3 500 instructions (spec 7.7); a row is that section and about
/// 200 instructions outside it, so a row under 3 500 keeps the section under 3 500, below
/// `CLEANUP_HOLD_MAX` 3 800 and `OBJ_HOLD_MAX` 4 000. It holds three rows: threads with no
/// budget, with budgets with no event, and with budgets whose events are in a full heap. The
/// stage weighs a thread by what its end does (kernel/src/process/teardown.rs, `exit_units`).
/// The rules 2 and 4 below leave these rows out: the measured values stand in `THREADS_ROWS`,
/// and a change that adds more than 48 instructions (4 a thread) to one of them says why in a
/// line here, with the new value. xtask prints the difference and does not fail on it.
/// `NULL_MAX` 266 -> 271 (SMP stage 1): the gate of a process, the atomic
/// reads of the scheduler's decision and the upcall state under the
/// scheduler lock moved the null call from 263 to 267 instructions (the
/// compiler's layout of the path; no single change owns them).
/// `NULL_MAX` 271 -> 275 (object_info THREAD_PLACE): every pass of `thread::run` writes the level
/// of the thread that goes to EL0 into the line of its CPU that other CPUs read (the decision of
/// tasks/2026-11-20-thread-place-kernel-decision.md, M3: the level must be right whatever
/// changed it, so the store is on every pass, whatever the switches); 275 measured, 4 over, a load of
/// the thread's level, the store, and the test of a switch with the store of the stint start.
/// The change is of the path, so the reviewer of the kernel decides whether it stays.
/// `NULL_MAX` 275 -> 277 (the stint of a thread begins at its return to EL0, stafeto#498): every
/// pass of `thread::run` reads the tag that says the stint waits for EL0 (one load, one test of a
/// bit); the paths that start a stint call out of line. 277 measured, 2 over, which are those two
/// instructions. The change is of the path, so the reviewer of the kernel decides whether it stays.
///
/// `NULL_MAX` 277 -> 278 (debug sessions, stafeto#1286), rule 2: the source of the path of a call
/// with no number is that of `main` (two arms of `dispatch`, and the look of `thread::run` at a gate
/// that is down), and its instructions in `dispatch` are the same. The one instruction over is a
/// branch in `sched::exit_loop`, whose quiescent point took a second test there
/// (`qsbr::pending() && qsbr::pass()`); 278 is measured.
///
/// The way out since v0.10.0 (stafeto#998, #1286): a trace of the executed instructions of the
/// null call shows 4 more than the 274 of v0.10.0, all in `exit_loop`: the look at the
/// watchdog's deadline in `timer::first_for_decide` (an address, a load, a compare, a select).
/// The path gave back 7 (user::enter and the body of sched::resume in their callers, a direct
/// branch to `exit_loop`): 271 measured, and `NULL_MAX` stays.
///
/// Rules for a guard that fires (the paths are deterministic under -icount,
/// so a firing is no noise and a repeat does not clear it):
/// 1. The commit that trips a guard either gives the path back or raises
///    the constant in the same commit, with a line here: the new number,
///    the commit, the reason.
/// 2. When the source of the path did not change (the compiler moved the
///    code) and the excess is at most `NULL_SLACK` for `null`
///    the author raises it with that line; a larger excess or a changed
///    path needs the decision of the reviewer of the kernel (for the S5
///    rows, which stand 10 % above the measure, of the realtime reviewer:
///    `rtbench --short --icount --marks` prints the segments of the path).
/// 3. A change of the Rust toolchain measures both rows again and sets the
///    constants anew in the same commit.
/// 4. The guard looks down too: when the room is larger than the slack,
///    `guard_lower_hint` prints "lower <NAME> to N", the measure plus the
///    room the guard keeps (4, and 16 for S5; it does not fail), and
///    the next commit lowers the constant, so that a shorter path does not
///    turn into room for later growth.
const NULL_MAX: u64 = 278;
/// The longest hold of the lock OBJ (kernel/src/obj.rs) in instructions
/// under -icount, over every kernel test and EL0 test of both images: the
/// term of each other CPU's wait for it (B_N = B + (N-1) * OBJ_HOLD_MAX +
/// C_cmd, decision 3 of the SMP design). A class of calls that holds longer
/// goes in portions or narrows its section; the kernel prints the number as
/// `obj hold ticks: longest=N`.
const OBJ_HOLD_MAX: u64 = 4_000;
/// The blocking time of a kernel call on four CPUs, B_4 = B + 3 *
/// OBJ_HOLD_MAX: the call's own longest portion and the sections of the
/// three CPUs ahead of it in the ticket lock. Decision of the stage 3
/// review: `kernel_tests` fails B_4 above this bound from stage 4. The ASID
/// section that begins a new generation is a section like the rest (stage 5).
const B4_MAX: u64 = 32_000;
/// Whether `kernel_tests` fails B_4 with the takes of OBJ in a stretch
/// above B4_MAX: on, since every stretch between two polls for an interrupt
/// takes OBJ once, whatever it serves.
const B4_TAKES_ENFORCED: bool = true;
/// The room above the longest hold that `check_obj_hold` leaves before it
/// asks to lower `OBJ_HOLD_MAX` (rule 4 of the guards), and what a lowered
/// limit keeps above the measure.
const OBJ_HOLD_SLACK: u64 = 500;
const OBJ_HOLD_KEEP: u64 = 250;
const THREADS_MAX: u64 = 3_500;
/// The rows of `teardown portions` that `THREADS_MAX` holds, each with its measured value.
const THREADS_ROWS: [(&str, u64); 3] = [
    ("threads_ready", 3_208),
    ("threads_budget", 2_422),
    ("threads_event", 3_170),
];
/// The two queues of commands (#936, step 2) took S5 from 3,038 to 3,050 on the development machine,
/// 2 more than their decision allowed, accepted once in review: ci measures about 6 more, so about 7
/// are left. The next growth of this path gives instructions back.
const S5_ICOUNT_MAX: u64 = 3_063;
/// S5x on the real processor (SMP stage 6): the median of 200 requests for the handler of a
/// thread on another CPU, with the target waiting in WFI and with a lower thread on its CPU, in
/// nanoseconds: the ticks of the counter the guest prints (`counter N Hz`; on HVF 24 MHz, 41.67 ns
/// a tick, where the -icount constants above count 16 ns ticks) times the period of the counter.
/// The rows have a fast and a slow mode on the M4 Pro (the lower-thread row about 53 ticks in
/// eleven of twelve quiet sessions, 113 to 126 in the others). The fast mode is judged: the step
/// measures in up to three runs and judges the lowest median of each row, stopping at the first
/// run in which both pass. The limits are the largest fast median plus 10 %: 55 + 10 % is 61
/// ticks (2 550 ns) for the lower thread, 199 + 10 % is 219 ticks (9 150 ns) for the idle row.
/// GICv2 has no limit yet (its numbers are printed and nothing is judged) until it is measured on this host. The limit of
/// the board (stage 7) replaces these.
const S5X_HVF_NS: [(&str, Option<(u64, u64)>); 2] =
    [("HVF GICv3", Some((9_150, 2_550))), ("HVF GICv2", None)];
/// Runs of the step at most.
const S5X_RUNS: usize = 3;
/// The one minute load average of the host from which the step does not measure: it waits for the
/// load to fall (`S5X_WAIT_STEPS` times `S5X_WAIT_STEP`) and, when it does not, the result is
/// "not judged", which fails the run.
const S5X_MAX_LOAD: f64 = 4.0;
const S5X_WAIT_STEPS: usize = 60;
const S5X_WAIT_STEP: std::time::Duration = std::time::Duration::from_secs(10);

/// The counter's frequency a row of the test init names: `... of 100 (counter 24000000 Hz)`.
fn counter_hz(line: &str) -> Option<u64> {
    line.split("(counter ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

/// `ticks` of a counter of `hz` in nanoseconds.
fn ticks_ns(ticks: u64, hz: u64) -> u64 {
    (u128::from(ticks) * 1_000_000_000 / u128::from(hz.max(1))) as u64
}

/// The two medians of one run of the test init, in ticks of the counter of `hz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct S5xRun {
    idle: u64,
    lower: u64,
    hz: u64,
}

impl S5xRun {
    fn passes(&self, (idle_ns, lower_ns): (u64, u64)) -> bool {
        ticks_ns(self.idle, self.hz) <= idle_ns && ticks_ns(self.lower, self.hz) <= lower_ns
    }
}

/// What the step came to.
#[derive(Debug, PartialEq, Eq)]
enum S5xOutcome {
    /// Judged and within the limits (the lowest medians), after `runs`.
    Passed(Vec<S5xRun>),
    /// Judged and past them in every run.
    Past(Vec<S5xRun>),
    /// No limit for the machine: the runs are printed only.
    PrintOnly(Vec<S5xRun>),
    /// The load did not fall: nothing was measured that could be judged.
    Unjudged,
}

/// The step: `first` is the run the test init has made already, `measure` makes another. With a
/// limit, a host whose load is `S5X_MAX_LOAD` or more is waited for (`wait`, up to
/// `S5X_WAIT_STEPS` times; the first run is dropped after a wait) and then not judged when the
/// load stays; the runs go on until one passes, three at most.
fn s5x_step(
    limits: Option<(u64, u64)>,
    first: S5xRun,
    mut measure: impl FnMut() -> Result<S5xRun, String>,
    mut load: impl FnMut() -> Option<f64>,
    mut wait: impl FnMut(),
) -> Result<S5xOutcome, String> {
    let Some(limits) = limits else {
        return Ok(S5xOutcome::PrintOnly(vec![first]));
    };
    let busy = |load: &mut dyn FnMut() -> Option<f64>| load().is_some_and(|l| l >= S5X_MAX_LOAD);
    let mut first = Some(first);
    if busy(&mut load) {
        first = None;
        let mut steps = 0;
        while busy(&mut load) {
            if steps == S5X_WAIT_STEPS {
                return Ok(S5xOutcome::Unjudged);
            }
            wait();
            steps += 1;
        }
    }
    let mut runs: Vec<S5xRun> = Vec::new();
    while runs.len() < S5X_RUNS {
        let run = match first.take() {
            Some(run) => run,
            None => measure()?,
        };
        runs.push(run);
        let lowest = S5xRun {
            idle: runs.iter().map(|r| r.idle).min().unwrap_or(0),
            lower: runs.iter().map(|r| r.lower).min().unwrap_or(0),
            hz: run.hz,
        };
        if lowest.passes(limits) {
            return Ok(S5xOutcome::Passed(runs));
        }
    }
    Ok(S5xOutcome::Past(runs))
}

/// The medians of the two rows in the lines of a run.
fn s5x_run(lines: &[String]) -> Result<S5xRun, String> {
    let (rows, _) = smpmeasure::parse(lines);
    let one = |row: &str| -> Result<(u64, u64), String> {
        let found = rows
            .iter()
            .find(|r| r.name == row)
            .ok_or_else(|| format!("the test init printed no row {row:?}"))?;
        let hz = lines
            .iter()
            .find(|l| l.contains(row))
            .and_then(|l| counter_hz(l))
            .ok_or_else(|| format!("the row {row:?} names no counter frequency"))?;
        Ok((found.median, hz))
    };
    let (idle, hz) = one("S5x target waiting, its CPU idle")?;
    let (lower, _) = one("S5x target waiting, a lower thread on its CPU")?;
    Ok(S5xRun { idle, lower, hz })
}

/// The one minute load average of the host.
fn host_load() -> Option<f64> {
    unsafe extern "C" {
        fn getloadavg(loadavg: *mut f64, nelem: i32) -> i32;
    }
    let mut load = [0.0f64; 1];
    // SAFETY: one element is asked for and one is given.
    (unsafe { getloadavg(load.as_mut_ptr(), 1) } == 1).then_some(load[0])
}

/// Set by a run of ci: the S5x rows of HVF are printed where the test init runs (the kernel group's
/// `smp 4 asid` among others) and judged in the last step of the run, alone (`s5x_last_step`),
/// where no other guest loads the host.
static S5X_DEFERRED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn s5x_defer() {
    S5X_DEFERRED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The last step of `cargo xtask ci`: the test init on four CPUs on HVF, with the S5x rows judged
/// (the lowest of up to three runs, the wait for the load, unjudged fails). A host without HVF has
/// nothing to judge.
pub fn s5x_last_step() -> Result<(), String> {
    if let Err(why) = hvf_host() {
        println!("S5x on HVF: skipped: {why}");
        return Ok(());
    }
    S5X_DEFERRED.store(false, std::sync::atomic::Ordering::SeqCst);
    for m in [&qemu::HVF_V3, &qemu::HVF_V2] {
        init_tests_on(m, false, SMP_CPUS)?;
    }
    Ok(())
}

/// The S5x gate of a machine of HVF after its first run of the test init: `rerun` makes another.
fn s5x_hvf(
    name: &str,
    first: &[String],
    mut rerun: impl FnMut() -> Result<Vec<String>, String>,
) -> Result<(), String> {
    let Some((_, limits)) = S5X_HVF_NS.into_iter().find(|(n, _)| *n == name) else {
        return Ok(());
    };
    let first = s5x_run(first)?;
    if S5X_DEFERRED.load(std::sync::atomic::Ordering::SeqCst) {
        println!(
            "S5x on {name}: idle {} ticks, lower thread {} ticks at {} Hz; judged in the last step of the run",
            first.idle, first.lower, first.hz
        );
        return Ok(());
    }
    let outcome = s5x_step(
        limits,
        first,
        || s5x_run(&rerun()?),
        host_load,
        || std::thread::sleep(S5X_WAIT_STEP),
    )?;
    let show = |runs: &[S5xRun]| {
        for (n, r) in runs.iter().enumerate() {
            println!(
                "S5x on {name}, run {}: idle {} ticks = {} ns, lower thread {} ticks = {} ns",
                n + 1,
                r.idle,
                ticks_ns(r.idle, r.hz),
                r.lower,
                ticks_ns(r.lower, r.hz)
            );
        }
    };
    let slow = |runs: &[S5xRun]| {
        let Some(limits) = limits else { return 0 };
        runs.iter().filter(|r| !r.passes(limits)).count()
    };
    match outcome {
        S5xOutcome::PrintOnly(runs) => {
            show(&runs);
            println!("S5x on {name}: no limit yet, printed and not judged");
            Ok(())
        }
        S5xOutcome::Passed(runs) => {
            show(&runs);
            println!(
                "S5x on {name}: passed in {} runs, {} in the slow mode",
                runs.len(),
                slow(&runs)
            );
            Ok(())
        }
        S5xOutcome::Past(runs) => {
            show(&runs);
            Err(format!(
                "S5x on {name}: past {limits:?} ns in all {} runs (all in the slow mode)",
                runs.len()
            ))
        }
        S5xOutcome::Unjudged => Err(format!(
            "S5x on {name}: not judged: the one minute load of the host stayed at {S5X_MAX_LOAD} or more for {} s",
            S5X_WAIT_STEPS as u64 * S5X_WAIT_STEP.as_secs()
        )),
    }
}
const S4_ICOUNT_MAX: u64 = 3_478;
/// The room above which a guard asks to be lowered (rule 4).
const NULL_SLACK: u64 = 16;
/// The room each guard keeps above its measure when it is set or lowered.
const NULL_KEEP: u64 = 4;
const S5_ICOUNT_KEEP: u64 = 279;
const S5_ICOUNT_SLACK: u64 = 300;

/// The most one step of a service may take (one READ_INTO of up to
/// proto_fs::READ_INTO_MAX bytes in the RAM file service's loop, for
/// instance): term B, in ticks under -icount.
const RAM_STEP_MAX: u64 = TERM_B;

/// The most a portion of the process service may take: 0.8 of term B, so
/// that the noise between builds (1,200 ticks seen) and the margin of a
/// layout change stay inside B. Create, SpawnStart, ExecStart and ForkStart
/// are cut into portions (spec 2, 3.1): the request makes the record and
/// its process, and the page, the loader's code, its read-only data, its
/// data and stack and its thread follow, one portion each, as notices of
/// the loop's own channel at the level of the client, which the kernel
/// puts among the requests by level. Measured at the cut (4 branches,
/// -icount, the CPU time of the loop's thread): Create 8,659, SpawnStart
/// 11,853, ExecStart 9,875, ForkStart 10,850, the longest portion 13,580.
const PORTION_MAX: u64 = TERM_B * 8 / 10;

/// The room the process-steps number of a step keeps over the largest
/// measured step, in ticks: 1,200 is the noise the experts saw between
/// builds, rounded up.
const NOISE_MARGIN: u64 = 1_500;

/// The kinds of the lines of the RAM file service (tag 2), by the numbers
/// of proto_fs::Method.
const RAM_STEP_KINDS: [(usize, &str); 26] = [
    (1, "Open"),
    (13, "ReadAt"),
    (14, "OpenExec"),
    (59, "OpenExecFd"),
    (15, "Clone"),
    (17, "ReadInto"),
    (19, "Bind"),
    (20, "BindPending"),
    (21, "ResolveStart"),
    (22, "ResolveStep"),
    (23, "ResolveCancel"),
    (24, "ResolveSecond"),
    (25, "FinishBinding"),
    (34, "CloneExact"),
    (52, "CloneMore"),
    (51, "LayerStart"),
    (53, "LayerStep"),
    (44, "ChangeStart"),
    (45, "ChangeSecond"),
    (46, "ChangeStep"),
    (47, "ChangeQuery"),
    (48, "ChangeRelease"),
    // The statistics count every method from 64 on in the kind 63 (IpcJobs, ReadFdInto,
    // ReadAtFdInto and SnapshotFd): the detail of the longest step says which it was.
    (63, "IpcJobs, ReadFdInto, ReadAtFdInto, SnapshotFd"),
    (64, "notification"),
    (65, "maintenance"),
    (66, "session gone"),
];

/// The most a step of a service may wait in `send` for the answer of
/// another, in ticks under -icount (it applies to the calls of the services of POSIX and to the
/// calls to the process service: the callee of the call has no budgeted service above it. A
/// call whose callee has budgeted services above it, the composition service's COMMIT to the
/// display driver, has the bound of `frame_probe::call_wait_bound`), the heartbeat to init included (its wait
/// is counted until init answers, the counter in the reply: what passes
/// after that, until the service runs again, is the preemption by the levels
/// above it, term I of its response time, printed with no limit). For the
/// response-time analysis the wait of a client is a blocking term: C_ipc,
/// the longest step of the callee and the step of the request itself. For
/// a call that is no heartbeat: one round trip (C_ipc about
/// 2,000), the longest step of the callee that may be running (term B: the
/// portions of the process service stay under 0.8 B), and the step of the
/// request itself (term B), with a room of 10 %: 2 * 20,410 + 2,034 =
/// 42,854, and 42,854 + 10 % = 47,139 under 48,000. It was 130,000 while
/// SpawnStart ran as one step of 95,634 ticks with its margin; the cuts of
/// Create, SpawnStart, ExecStart and ForkStart into portions (F13) took
/// that term out of the sum. A client of level 30 that asks the process
/// service for GetLimit while another thread at level 10 spawns waits at
/// most that (the probe of `process-steps`, `steps_priority`). Seen at most
/// 16,503 (ramfs, the wait of its step for the process service).
const CALL_WAIT_MAX: u64 = 48_000;

/// The length of a tick of the timer of the QEMU virt machine (62.5 MHz), in nanoseconds.
const TICK_NS: u64 = 16;

/// The most a wait of kind `kind` of the service with the tag `tag` may last, in ticks. The
/// tags are 2 for the RAM service, 4 for the pipe service and 5 for the terminal service; T and C
/// come from the budgets in init's table. A service that has a budget makes its calls at the
/// level `low` (32) once the budget is spent, and the levels above it work inside the wait:
///
/// - the waits of kinds 64 to 66 (a notification, maintenance, a session that is gone) may last
///   until the replenishment gives the caller its own level back, T - C, so their bound is
///   CALL_WAIT_MAX + ticks(T - C);
/// - every request of the terminal service (tag 5) has the same CALL_WAIT_MAX + ticks(T - C): a
///   request may call the process service (a TtySignal, a vouch), which queues the walk of a
///   TtySignal and works at its own level less TTY_STEP_BELOW (52 - 3 = 49, below the
///   terminal's 50) while it is queued. A terminal that spent its budget calls from 32, below
///   that walk, and its call returns once the steps of the walk (a crowd of 64 members: eight
///   steps of 7,000 ticks and more) have run or the replenishment gives it level 50 back, T - C
///   at the most. Seen 86,546 ticks of kind 21 (the probe's TtySignal to a crowd of 64) and
///   42,306 of kind 28 (Detach);
/// - every other kind has CALL_WAIT_MAX + ticks(C1 + C2 + C3), the C of the three budgets, as
///   each of the other two services and the service itself may take its C above 32 once inside
///   the wait (a wait is shorter than T);
/// - a service without a budget keeps CALL_WAIT_MAX, for the calls it applies to (see
///   CALL_WAIT_MAX): the composition service's calls to the display driver are judged by
///   `frame_probe::call_wait_bound`, whatever the tag, in the probes of the screen.
fn call_wait_max(tag: &str, kind: usize) -> u64 {
    let budgets = match tag {
        "2" => init::table::ramfs::RAM_BUDGETS,
        "4" => init::table::ramfs::PIPE_BUDGETS,
        "5" => init::table::ramfs::TTY_BUDGETS,
        _ => &[],
    };
    match budgets.first() {
        Some(b) if (64..=66).contains(&kind) || tag == "5" => {
            CALL_WAIT_MAX + (b.t_ns - b.c_ns) / TICK_NS
        }
        Some(_) => {
            let c_ns: u64 = [
                init::table::ramfs::RAM_BUDGETS,
                init::table::ramfs::PIPE_BUDGETS,
                init::table::ramfs::TTY_BUDGETS,
            ]
            .iter()
            .filter_map(|b| b.first())
            .map(|b| b.c_ns)
            .sum();
            CALL_WAIT_MAX + c_ns / TICK_NS
        }
        None => CALL_WAIT_MAX,
    }
}

/// The kinds of the lines of the pipe service (tag 4), by the numbers of
/// proto_pipe::Method.
const PIPE_STEP_KINDS: [(usize, &str); 15] = [
    (1, "Create"),
    (2, "ReadStart"),
    (3, "ReadTake"),
    (4, "ReadCancel"),
    (5, "WriteStart"),
    (6, "WriteTake"),
    (7, "WriteCancel"),
    (8, "Close"),
    (9, "Clone"),
    (10, "GetFlags"),
    (11, "SetFlags"),
    (12, "Stat"),
    (13, "Abandon"),
    (64, "heartbeat: its own part, the send to init is the wait"),
    (65, "own step: a description let go of, a session gone"),
];

/// The asks for one shared object that wait at once in the run of the role
/// `stepwaiters` (16 children of 4 threads), at least: the table has 64
/// places and a process holds 4, so the round fills it but for the maker.
const WAITERS_MIN: u64 = 60;

/// The role `stepwaiters` filled the table of the waiting asks (the service
/// prints each new peak), and the steps that answer them and let them go
/// are the steps of kinds 60 (Share), 65 (the loop's own step, `share_step`)
/// and 64/66 (ends of the processes), which `process-steps` holds under
/// `TERM_B * 9 / 10` and B with the rest of the service.
fn check_share_waiters(lines: &[String]) -> Result<(), String> {
    let peak = lines
        .iter()
        .filter_map(|l| l.strip_prefix("posix-process: share waiters "))
        .filter_map(|n| n.trim().parse::<u64>().ok())
        .max()
        .unwrap_or(0);
    println!("shared object: {peak} asks waited at once");
    if peak < WAITERS_MIN {
        return Err(format!(
            "the role stepwaiters had {peak} asks wait at once, under {WAITERS_MIN}: the table was not full"
        ));
    }
    Ok(())
}

/// The kinds of the lines `service step: 6 kind K N ticks detail D` of init,
/// by the numbers of proto_init::Method and the notifications (64 a timer or
/// a notice of a worker, 65 own, 66 a session gone).
const INIT_STEP_KINDS: [(usize, &str); 13] = [
    (1, "Start"),
    (2, "Register"),
    (3, "Connect"),
    (4, "Heartbeat"),
    (5, "List"),
    (6, "Stats"),
    (7, "Ping"),
    (8, "Adopt"),
    (9, "Adopted"),
    (11, "Replaced"),
    (64, "notification"),
    (65, "own"),
    (66, "session gone"),
];

/// The methods of init the steps probe makes every service and its crowd
/// use: they have to have run, or the measure of init's steps holds nothing.
const INIT_STEPS_SEEN: [usize; 4] = [1, 2, 3, 4];

/// The steps of init (tag 6, feature `steps` of init), each under term B:
/// the member of the wait of every service for init that is init's longest
/// step (the response time of a service counts it in its blocking term
/// beside the exchange and the HEARTBEATs of the others in the queue).
fn check_init_steps(lines: &[String]) -> Result<Vec<(usize, u64, u64)>, String> {
    let init = longest_steps(lines, "6");
    step_line::within_b(lines, "6", step_line::Kinds::All)?;
    for kind in INIT_STEPS_SEEN {
        if !init.iter().any(|(k, ..)| *k == kind) {
            return Err(format!("init printed no step of kind {kind}: {init:?}"));
        }
    }
    if let Some((kind, ticks, _)) = init.iter().find(|(_, ticks, _)| *ticks > TERM_B) {
        return Err(format!(
            "init: a step of kind {kind} took {ticks} ticks, past B {TERM_B}"
        ));
    }
    let longest = init.iter().map(|r| r.1).max().unwrap_or(0);
    println!("init steps: the longest {longest} of B {TERM_B}");
    Ok(init)
}

/// The shortest time init lets pass from a heartbeat to the next before it
/// kills the service, less the period: init's watchdog is `deadline_ns` of
/// the record (1,000 ms in the table of the run, at least three periods of
/// 250 ms), and a heartbeat sent at the period of the timer must have been
/// answered, and the service run again, within the deadline less the period.
/// The counter of the image is 62.5 MHz (QEMU's virt), a tick 16 ns.
const WATCH_LEFT_TICKS: u64 = (1_000 - 250) * 62_500;

/// The tag of the lines of steps of the console driver (services/uart, feature `steps`).
const CONSOLE_DRIVER_TAG: &str = "18";

/// The kinds of the calls the terminal service makes to the console driver on a loan, WRITE_SOME
/// (11) and ROOM (12), and the longest such call allowed in ticks: B_K of 150 us, 9,375 ticks of
/// 16 ns, which the bound of the terminal's window (`tests/service-budget`) holds as the overrun
/// at the edge.
const CONSOLE_LOAN_KINDS: [usize; 2] = [11, 12];
const CONSOLE_LOAN_STEP_MAX: u64 = 150_000 / TICK_NS;

/// The steps of the console driver (tag 18) each under 0.9 of term B (the calls on a loan under
/// B_K), the notices too (kind 64
/// holds the ticks that take the kernel log, the longest of its steps): the driver has to have
/// printed a table with a step of the log tick (kind 64 or 65) and of the calls of the terminal
/// (WRITE_SOME, 11).
fn check_console_driver_steps(lines: &[String]) -> Result<(), String> {
    let rows = longest_steps(lines, CONSOLE_DRIVER_TAG);
    step_line::within_b(lines, CONSOLE_DRIVER_TAG, step_line::Kinds::All)?;
    for kind in [11usize] {
        if !rows.iter().any(|(k, ..)| *k == kind) {
            return Err(format!(
                "the console driver printed no step of kind {kind}: {rows:?}"
            ));
        }
    }
    if !rows.iter().any(|(k, ..)| *k == 64 || *k == 65) {
        return Err(format!(
            "the console driver printed no step of its log tick: {rows:?}"
        ));
    }
    // The calls the terminal service makes on a loan (WRITE_SOME and ROOM, when the driver runs in
    // the background and the time goes to the terminal's budget) may not be longer than the
    // overrun at the edge, B_K of 150 us, that the bound of the terminal's window already holds.
    if let Some((kind, ticks, detail)) = rows.iter().find(|(kind, ticks, _)| {
        CONSOLE_LOAN_KINDS.contains(kind) && *ticks > CONSOLE_LOAN_STEP_MAX
    }) {
        return Err(format!(
            "the console driver: a call of kind {kind} served on a loan took {ticks} ticks (detail {detail}), past B_K, {CONSOLE_LOAN_STEP_MAX}"
        ));
    }
    let bound = TERM_B * 9 / 10;
    if let Some((kind, ticks, detail)) = rows.iter().find(|(_, ticks, _)| *ticks > bound) {
        return Err(format!(
            "the console driver: a step of kind {kind} took {ticks} ticks (detail {detail}), past 0.9 of B, {bound}"
        ));
    }
    let longest = rows.iter().map(|r| r.1).max().unwrap_or(0);
    println!("console driver steps: the longest {longest} of {bound} (0.9 B)");
    Ok(())
}

/// The heartbeats of the services (tags 1, 2, 4, 10, 11): each has a wait
/// until init answered it, under CALL_WAIT_MAX with the other waits
/// (`check_waits`), and the preemption after the answer, which is printed
/// without a limit (term I of the response time of the service, set by the
/// load above it). The whole answer of a heartbeat, its own part, the wait
/// and the preemption, stays under WATCH_LEFT_TICKS, the requirement of the
/// watchdog. Every service has divided a wait: `rt` counts the replies whose
/// counter falls in the span of the send (`service beats: T N`), at least
/// one in each service, or the reply of init carries no counter or the
/// division is gone.
fn check_heartbeats(lines: &[String]) -> Result<(), String> {
    for tag in ["1", "2", "4", "10", "11"] {
        let waits = longest_waits(lines, tag);
        let wait = wait_of(&waits, 64);
        if wait == 0 {
            return Err(format!(
                "the service of tag {tag}: no wait of the heartbeat counted: {waits:?}"
            ));
        }
        let preempt = wait_of(&longest_preempts(lines, tag), 64);
        let own = longest_steps(lines, tag)
            .iter()
            .find(|r| r.0 == 64)
            .map_or(0, |r| r.1);
        let whole = own + wait + preempt;
        let prefix = format!("service beats: {tag} ");
        let divided = lines
            .iter()
            .filter_map(|l| l.strip_prefix(prefix.as_str()))
            .filter_map(|n| n.trim().parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        println!(
            "heartbeat of service {tag}: waited {wait} of {CALL_WAIT_MAX} for init, preempted {preempt} after its answer (term I, no limit), own {own}, whole {whole} of {WATCH_LEFT_TICKS} the watchdog leaves, {divided} replies divided"
        );
        if divided == 0 {
            return Err(format!(
                "the service of tag {tag} divided no wait of a heartbeat: the reply of init carries no counter, or the wait is not divided"
            ));
        }
        if whole > WATCH_LEFT_TICKS {
            return Err(format!(
                "the heartbeat of the service of tag {tag} took {whole} ticks, past the {WATCH_LEFT_TICKS} the watchdog leaves"
            ));
        }
    }
    Ok(())
}

/// The kinds of the lines `service step: T kind K N ticks detail D` of the
/// process service (tag 1), by the numbers of proto_process::Method.
const STEP_KINDS: [(usize, &str); 25] = [
    (1, "Create"),
    (13, "Kill"),
    (21, "Vouch"),
    (53, "RetainedLoader"),
    (55, "GetLimit"),
    (56, "SetLimit"),
    (57, "GetGroups"),
    (58, "Timer"),
    (59, "Queue"),
    (62, "List"),
    (22, "SpawnStart"),
    (23, "Boot"),
    (24, "Take"),
    (25, "SpawnCommit"),
    (46, "Image"),
    (28, "ExecStart"),
    (29, "ExecCommit"),
    (31, "Replace"),
    (34, "ForkStart"),
    (35, "ForkCommit"),
    (36, "ForkAbort"),
    (10, "WaitStart"),
    (64, "notification"),
    (65, "expiry of timers"),
    (66, "session gone"),
];

/// The kinds of the lines `loader step: kind K N ticks detail D` of a
/// loader that copies a fork (services/loader, feature `steps`), each a
/// kernel call or the copy of one piece.
const LOADER_STEP_KINDS: [(usize, &str); 9] = [
    (1, "mem_create"),
    (2, "map of the new object"),
    (3, "mem_map of a piece"),
    (4, "copy of a piece"),
    (5, "mem_unmap of a piece"),
    (6, "remap with the access"),
    (7, "handle_duplicate"),
    (8, "Regions"),
    (9, "Go, the whole copy"),
];

/// The reports of the loaders in `lines`, one list for each loader that
/// copied a fork (feature `steps` of services/loader): (kind, ticks,
/// detail) in the order of the kinds. A loader serves one fork and prints
/// its kinds in rising order once the console is its client's, so a kind
/// that does not rise starts the next report.
fn loader_reports(lines: &[String]) -> Vec<Vec<(usize, u64, u64)>> {
    let mut reports: Vec<Vec<(usize, u64, u64)>> = Vec::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("loader step: kind ") else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [kind, ticks, "ticks", "detail", detail] = words.as_slice() else {
            continue;
        };
        let (Ok(kind), Ok(ticks), Ok(detail)) = (kind.parse(), ticks.parse(), detail.parse())
        else {
            continue;
        };
        match reports.last_mut() {
            Some(last) if last.last().is_some_and(|&(k, ..)| k < kind) => {
                last.push((kind, ticks, detail));
            }
            _ => reports.push(vec![(kind, ticks, detail)]),
        }
    }
    reports
}

/// The steps of the loader that copies a fork, from the reports of its
/// loaders. Kind 8, `Regions`, is a step of the loader as a service: one
/// request that admits up to `MESSAGE_HANDLES` regions against those it
/// already holds and takes their handles. The cost of a request rises with
/// the regions held (the admission of a region reads every region held),
/// and the loader reports its longest request with at least
/// `LOADER_REGIONS_MIN` regions held, the number in its detail, in the CPU
/// time of its thread: it runs at the level of its client, and a pass of a
/// service above it (the audit of the RAM file service, a timer) adds
/// tens of thousands of ticks to the clock of one request in twenty, the
/// interference of the others (term I of the response time) and no step of
/// the loader. The parent of the role `stepforkmany` fills the map with
/// pages that do not join, and that report has to exist. It stays
/// under `TERM_B * 9 / 10` like the new methods of the services. Kinds 1 to
/// 7 are kernel calls of the copy, whose portions the kernel's B bounds and
/// whose wall time is the sum of the portions and of the processes above
/// the child, and kind 9 is the whole copy: they are printed, the last with
/// the regions it copied, and carry no limit here.
fn check_loader_steps(lines: &[String]) -> Result<(), String> {
    let reports = loader_reports(lines);
    let of = |report: &[(usize, u64, u64)], kind: usize| {
        report
            .iter()
            .find(|(k, ..)| *k == kind)
            .map(|&(_, t, d)| (t, d))
    };
    let filled = qemu::number_after(lines, "posix-procs: steps: fork with ").unwrap_or(0);
    if filled < LOADER_REGIONS_MIN {
        return Err(format!(
            "the fork with a full map had {filled} mappings, under {LOADER_REGIONS_MIN}, or did not run"
        ));
    }
    if !reports.iter().any(|r| of(r, 9).is_some()) {
        return Err("no loader step of a copy: the forks did not run".into());
    }
    for kind in 1..=7 {
        let most = reports.iter().filter_map(|r| of(r, kind)).max();
        println!(
            "loader step {kind}, a kernel call: {} ticks at most",
            most.map_or(0, |m| m.0)
        );
    }
    let go = reports
        .iter()
        .filter_map(|r| of(r, 9))
        .max()
        .unwrap_or_default();
    println!(
        "loader step 9, the whole copy: {} ticks over {} regions at most",
        go.0, go.1
    );
    let limit = TERM_B * 9 / 10;
    // The full map is proved by the line "fork with N one page mappings"
    // above. A report of Regions comes from any copy of 80 regions or more
    // (the floor of the loader's report), and the longest request of a full
    // copy can fall short of the full number (108, 112 and 92 were seen), so
    // the reports have to exist and stay under the limit, and no more.
    let mut seen = 0;
    for (ticks, held) in reports.iter().filter_map(|r| of(r, 8)) {
        println!(
            "loader step 8, Regions: {ticks} of {limit} (B {TERM_B} less 10 %) with {held} regions held"
        );
        seen += 1;
        if ticks == 0 || ticks > limit {
            return Err(format!(
                "the loader's step Regions took {ticks} ticks with {held} regions held, past {limit} (B {TERM_B} with a reserve of 10 %), or none"
            ));
        }
    }
    if seen == 0 {
        return Err(
            "no loader reported the step Regions: the fork with a full map did not copy".into(),
        );
    }
    Ok(())
}

/// The stack of the loaders (feature `stack-depth` of services/loader): each
/// reports how deep it went, and the deepest keeps `LOADER_STACK_MARGIN` bytes
/// of the stack free, because a stack that overflows writes the loader's data
/// below it. At least one report has to exist.
const LOADER_STACK_MARGIN: u64 = 2048;

fn check_loader_stack(lines: &[String]) -> Result<(), String> {
    let mut deepest = 0;
    let mut size = 0;
    let mut reports = 0;
    for line in lines {
        let Some(rest) = line.strip_prefix("loader stack: used ") else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let [used, "of", total] = words.as_slice() else {
            continue;
        };
        let (Ok(used), Ok(total)) = (used.parse::<u64>(), total.parse::<u64>()) else {
            continue;
        };
        (deepest, size, reports) = (deepest.max(used), total, reports + 1);
    }
    if reports == 0 {
        return Err("no loader reported the depth of its stack".into());
    }
    println!("loader stack: {deepest} of {size} bytes at most over {reports} loaders");
    if deepest + LOADER_STACK_MARGIN > size {
        return Err(format!(
            "a loader's stack went {deepest} of {size} bytes deep, less than {LOADER_STACK_MARGIN} free"
        ));
    }
    Ok(())
}

/// The regions a loader holds in the forks of the full map, the floor of the
/// report of `Regions` (`steps::FLOOR` of services/loader): the parent of
/// the role fills the map with one-page mappings until it is full
/// (`STEPS_FORK_PAGES` at least, the 128 places less the program's own).
/// A child binds one object for each group of regions and the table of
/// objects holds 128, so the fork with the map full runs.
const LOADER_REGIONS_MIN: u64 = 100;

/// The longest step of each kind in `lines`: (kind, ticks, detail), by the time less the charge
/// of the preemptions in the step (`step_line`). The hard check against B is `step_line::within_b`,
/// which a probe calls for the kinds it judges.
fn longest_steps(lines: &[String], tag: &str) -> Vec<(usize, u64, u64)> {
    step_line::longest_warned(lines, tag, TERM_B)
}

/// The longest wait of each kind in `lines`: (kind, wait, whole step), from
/// the lines `service wait: T kind K W ticks of A` that `rt` prints (feature
/// `step-stats`) when the wait of a kind grows, so the last line of a kind
/// is its longest. W is the time the step spent in `send` waiting for
/// another service, A the whole step of that case.
fn longest_waits(lines: &[String], tag: &str) -> Vec<(usize, u64, u64)> {
    longest_of(lines, "wait:", tag)
}

/// The longest preemption of each kind of the service `tag`, after the
/// answer of init to its HEARTBEAT: (kind, ticks, step), from the lines
/// `service preempt: T kind K P ticks of A`.
fn longest_preempts(lines: &[String], tag: &str) -> Vec<(usize, u64, u64)> {
    longest_of(lines, "preempt:", tag)
}

fn longest_of(lines: &[String], word: &str, tag: &str) -> Vec<(usize, u64, u64)> {
    let mut out: Vec<(usize, u64, u64)> = Vec::new();
    for line in lines {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [
            "service",
            line_word,
            line_tag,
            "kind",
            kind,
            wait,
            "ticks",
            "of",
            whole,
        ] = words.as_slice()
        else {
            continue;
        };
        if *line_tag != tag || *line_word != word {
            continue;
        }
        let (Ok(kind), Ok(wait), Ok(whole)) = (kind.parse(), wait.parse(), whole.parse()) else {
            continue;
        };
        match out.iter_mut().find(|(k, ..)| *k == kind) {
            Some(row) => *row = (kind, wait, whole),
            None => out.push((kind, wait, whole)),
        }
    }
    out
}

/// The wait of kind `kind` in `waits`, 0 when none.
fn wait_of(waits: &[(usize, u64, u64)], kind: usize) -> u64 {
    waits.iter().find(|r| r.0 == kind).map_or(0, |r| r.1)
}

/// Fails when a wait in the lines of the services `tags` passes
/// `call_wait_max` (CALL_WAIT_MAX, more for the kinds 64 to 66 of a service with a budget and for
/// every request of the terminal service; the heartbeat, kind 64, included), or when `rt` cut an
/// accounting that added up to more than its step.
fn check_waits(lines: &[String], tags: &[&str], who: &str) -> Result<(), String> {
    check_waits_by(lines, tags, who, &call_wait_max)
}

/// `check_waits` with the bound of a wait given by `max` for the tag and the kind: the image
/// whose services stand above the callee in the wait has its own (`frame_probe::call_wait_bound`).
fn check_waits_by(
    lines: &[String],
    tags: &[&str],
    who: &str,
    max: &dyn Fn(&str, usize) -> u64,
) -> Result<(), String> {
    if let Some(line) = lines.iter().find(|l| l.starts_with("service wait cut:")) {
        return Err(format!("{who}: the accounting of a wait was cut: {line}"));
    }
    if let Some(line) = lines
        .iter()
        .find(|l| l.starts_with("service step cpu lost:"))
    {
        return Err(format!("{who}: the CPU time of a step was lost: {line}"));
    }
    for tag in tags {
        for (kind, wait, whole) in longest_waits(lines, tag) {
            let max = max(tag, kind);
            if wait > max {
                return Err(format!(
                    "{who} (tag {tag}): kind {kind} waited {wait} ticks of a step of {whole}, past {max}"
                ));
            }
        }
    }
    Ok(())
}

/// The figures of every repeat on the starvation line, after "; repeats: ": fields separated by
/// "; ", each a name and three words (numbers, or yes and no for "finished").
fn repeat_field<'a>(line: &'a str, name: &str) -> Result<Vec<&'a str>, String> {
    let tail = line
        .split_once("; repeats: ")
        .ok_or_else(|| format!("the starvation line has no repeats: {line}"))?
        .1;
    let words = tail
        .split("; ")
        .find_map(|field| field.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| format!("the starvation line has no repeat field {name:?}: {line}"))?;
    let words: Vec<&str> = words.split(' ').collect();
    if words.len() != STARVATION_REPEATS {
        return Err(format!(
            "the starvation line has {} figures in {name:?} and {STARVATION_REPEATS} are due: {line}",
            words.len()
        ));
    }
    Ok(words)
}

fn repeat_numbers(line: &str, name: &str) -> Result<Vec<u64>, String> {
    repeat_field(line, name)?
        .iter()
        .map(|w| {
            w.parse()
                .map_err(|_| format!("the starvation line has {w:?} in {name:?}: {line}"))
        })
        .collect()
}

/// The repeats of the long rmdir the probe makes, alone and against the flood.
const STARVATION_REPEATS: usize = 3;

/// G1: every repeat ends within 10 s, has no restart and takes the request count it takes alone
/// (the same in every repeat, and not zero); the least time against the flood is at most 2.5 times
/// the least time alone, and the line's own least figures are those of the repeats.
fn starvation_line(line: &str) -> Result<(), String> {
    let verdict = format!("finished within 10 s: {STARVATION_ENDS_WITHIN_10_S}");
    if !line.contains(&verdict) {
        return Err(format!(
            "the starvation line does not say {verdict:?}: update the expectation \
             STARVATION_ENDS_WITHIN_10_S if the change is meant: {line}"
        ));
    }
    let lines = [line.to_owned()];
    let number = |prefix: &str| {
        qemu::number_after(&lines, prefix)
            .ok_or_else(|| format!("the line has no number after {prefix:?}: {line}"))
    };
    if number("against a loop of utimensat: ")? != 0 {
        return Err(format!("G1: the long rmdir restarted: {line}"));
    }
    if let Some(word) = repeat_field(line, "finished")?
        .iter()
        .find(|w| **w != STARVATION_ENDS_WITHIN_10_S)
    {
        return Err(format!(
            "G1: a repeat of the long rmdir finished within 10 s: {word}: {line}"
        ));
    }
    if let Some(n) = repeat_numbers(line, "restarts")?.iter().find(|n| **n != 0) {
        return Err(format!(
            "G1: a repeat of the long rmdir restarted {n} times: {line}"
        ));
    }
    let requests = repeat_numbers(line, "requests")?;
    let alone_requests = repeat_numbers(line, "alone requests")?;
    for (i, (r, a)) in requests.iter().zip(&alone_requests).enumerate() {
        if r != a || *r == 0 {
            return Err(format!(
                "G1: request count changed from {a} to {r} in repeat {}: {line}",
                i + 1
            ));
        }
    }
    if requests
        .iter()
        .chain(&alone_requests)
        .any(|n| *n != requests[0])
    {
        return Err(format!("G1: the repeats differ in request count: {line}"));
    }
    let took = repeat_numbers(line, "took")?.into_iter().min().unwrap_or(0);
    let alone = repeat_numbers(line, "alone")?
        .into_iter()
        .min()
        .unwrap_or(0);
    if (number("took ")?, number("alone ")?) != (took, alone) {
        return Err(format!(
            "G1: the least figures of the line are not those of its repeats: {line}"
        ));
    }
    if took.saturating_mul(2) > alone.saturating_mul(5) {
        return Err(format!(
            "G1: the long rmdir took {took} ticks against the flood at the least of \
             {STARVATION_REPEATS} repeats, more than 2.5 times the {alone} ticks it takes alone at \
             the least: {line}"
        ));
    }
    Ok(())
}

/// Whether the long rmdir of the starvation line (G1 of 5i-5b) ends within
/// ten seconds against the flood of utimensat: "no" until 5i-5b step 2 (a
/// change of the file raised the epoch every operation proved its path in),
/// "yes" since the epoch of a directory (a change of a file raises nothing).
/// A change either way is a change of the expectation, made here.
const STARVATION_ENDS_WITHIN_10_S: &str = "yes";

/// The most repeats of JOBS_FULL one thread of a volley makes (G6): the wait
/// for room doubles from one millisecond to sixteen.
const VOLLEY_REPEATS_MAX: u64 = 64;

/// The rounds of the audit of the RAM file service that the steps probe
/// saw end. A round starts every 250 ms of the clock and the probe runs for
/// about 48 s of it, which is some 190 rounds; an audit that waits for a
/// timer it no longer has goes on only by the events of other work and ends
/// about a quarter of them. Half is the bound.
const AUDIT_ROUNDS_MIN: usize = 100;

fn check_audit_rounds(lines: &[String]) -> Result<(), String> {
    let rounds = lines
        .iter()
        .filter(|line| line.starts_with("ramfs: audit round "))
        .count();
    if rounds < AUDIT_ROUNDS_MIN {
        return Err(format!(
            "the RAM file service ended {rounds} rounds of its audit in the steps probe, \
             fewer than {AUDIT_ROUNDS_MIN}: the audit does not go on after a wait"
        ));
    }
    println!("ramfs: {rounds} rounds of the audit ended");
    Ok(())
}

/// The longest step of the process service under -icount with the crowd
/// of children of tests/posix-procs in its steps mode: kill(-1), spawn,
/// exec, the ends of all, and a Vouch with the identity channel full.
/// The crowd is `branches` branches of 32 children each (up to 7; with 7,
/// 24 children of the probe's own beside them).
/// Prints a row for each kind of step, checks that the longest Vouch stays
/// under VOUCH_TICKS_MAX, and the numbers go to `target/measure`.
/// The lines of the operations on names that the steps probe prints before the
/// crowd (names-volley.c): the times of the operations alone, the long rmdir
/// against the loop of utimensat (its restarts and whether it ended within ten
/// seconds), the long operations against the other floods (G2 to G5), and the
/// volley of 112 completed renames and the held-job case that repeats a
/// refused Start after releasing capacity. The lines go to the report output.
fn names_lines(lines: &[String]) -> Result<Vec<String>, String> {
    let shown: Vec<&String> = lines
        .iter()
        .filter(|line| line.starts_with("posix-procs: names "))
        .collect();
    let find = |what: &str| {
        shown
            .iter()
            .find(|line| line.contains(what))
            .map(|line| line.as_str())
            .ok_or_else(|| format!("the steps probe printed no line with {what:?}"))
    };
    for row in [
        "names time a missing component:",
        "names time unlink /tmp/a:",
        "names time rmdir:",
        "names time chdir to depth 64:",
        "names time getcwd at depth 64:",
        "names time a path of 32 links:",
        "names time rename of a directory under a chain 64 deep:",
        "names time rmdir with a full table:",
        "names thread cost:",
    ] {
        find(row)?;
    }
    // G1: the long rmdir against the loop of utimensat of a file of its own: in every repeat it ends
    // within 10 s with no restart and the request count it has alone, and the least time of the
    // repeats is at most 2.5 times the least time alone. The periodic work above the clients (the
    // heartbeats, the audit round of the file service) lands in a repeat or not by the phase of the
    // boot, so the least of three is the figure that carries no phase.
    let starvation = find("names starvation:")?;
    starvation_line(starvation)?;
    let number = |lines: &[String], prefix: &str| {
        qemu::number_after(lines, prefix)
            .ok_or_else(|| format!("the line has no number after {prefix:?}: {lines:?}"))
    };
    // G2 and G3: a long path of links against the creation and removal of a
    // name elsewhere, the rename of a directory under a chain of 64 against
    // the mode of a file: both end, with no restart. G4 and G5 (the same
    // directory, the moves of directories) are printed for the report.
    for (tag, what) in [
        ("G2", "a path of 32 links"),
        ("G3", "the rename of a directory"),
        ("G2b", "a rename against a colliding name"),
    ] {
        let line = find(&format!("names interference {tag}:"))?;
        if !line.contains("0 restarts, finished within 10 s: yes") || !line.contains(what) {
            return Err(format!(
                "{tag}: the operation must end within 10 s with no restart: {line}"
            ));
        }
    }
    for tag in ["G4", "G5"] {
        find(&format!("names interference {tag}:"))?;
    }
    // The volley of 112 renames in one directory, and the same with a
    // directory for each process: both end in all renames, both give the
    // numbers 5i-5b compares with.
    for (what, volley) in [
        ("common directory", find("names volley:")?),
        (
            "directory for each process",
            find("names volley in directories:")?,
        ),
    ] {
        if !volley.contains("112 renames, all done") {
            return Err(format!(
                "the volley ({what}) did not end in 112 renames: {volley}"
            ));
        }
        let lines = [volley.to_owned()];
        for number in [
            "the most repeats of JOBS_FULL of one thread ",
            "the most restarts of one rename ",
            "the longest rename ",
        ] {
            qemu::number_after(&lines, number)
                .ok_or_else(|| format!("the volley ({what}) line has no {number:?}: {volley}"))?;
        }
        // G6: the wait for room keeps the repeats of a thread down.
        let repeats =
            qemu::number_after(&lines, "the most repeats of JOBS_FULL of one thread ").unwrap_or(0);
        if repeats > VOLLEY_REPEATS_MAX {
            return Err(format!(
                "G6: a thread of the volley ({what}) repeated its Start {repeats} times, past \
                 {VOLLEY_REPEATS_MAX}: {volley}"
            ));
        }
    }
    find("names admission: 24 held renames, JOBS_FULL twice, released one, retry renamed")?;
    find("names volley ok")?;
    // A process that goes in the middle of a prepaid rename, by _exit and by
    // execve: the names stay, and the places of the root come back.
    find("names gone ok")?;
    // The worst states of the steps of the service built on purpose: a Start
    // into a table of 127 jobs with two paths of 511 bytes and a descriptor
    // for a base, and the restart after a stale proof at the commit of a
    // rename of a directory over an empty one.
    let publish = find("names bounds commit after 500 rival names: 0 restarts")?;
    let publish_line = [publish.to_owned()];
    let ticks = number(&publish_line, ", commit ")?;
    let baseline = number(&publish_line, "baseline ")?;
    if ticks == 0 || baseline == 0 || ticks > baseline.saturating_add(NOISE_MARGIN) {
        return Err(format!("publication grew with 500 rival names: {publish}"));
    }
    for count in [1, 32] {
        let row = find(&format!("names bounds reclaim: {count} nodes with pages"))?;
        if !row.contains(&format!("backlog {count} -> {}", count + 1))
            || !row.ends_with("0 restarts")
        {
            return Err(format!(
                "the reclamation commit has wrong queue counts: {row}"
            ));
        }
        let pages = row
            .split(", pages ")
            .nth(1)
            .ok_or_else(|| format!("no paid pages in {row}"))?;
        let pages_line = [format!("pages {pages}")];
        let before = number(&pages_line, "pages ")?;
        let after = number(&pages_line, " -> ")?;
        if before < count || after + u64::from(count >= 32) != before {
            return Err(format!(
                "the reclamation commit released the wrong number of pages: {row}"
            ));
        }
    }
    find("names bounds ok")?;
    Ok(shown.iter().map(|line| (*line).clone()).collect())
}

/// The pages the checked budget of a snapshot (nine tenths of the quota) has
/// grown by. relibc's pin-f9e06ddd (#979) waits for the table of threads in a
/// function of its own, which moved the parent of the names workload from 576
/// pages, exactly the nine tenths of 640, to 577. Measured with the old pin
/// and the same probe: 576. The libc-test fixes of relibc (pin-1bf8e5e6: the
/// scanf engine, the strftime and strptime rewrites, the floatscan of musl in
/// the binary of the probe) made the parent 579 pages, measured against 577
/// with pin-10660bcf and the same probe: two more pages. On the tree that
/// joins them with the lazy thread stacks (#1083, #1084; pin-18b265b1 and the
/// layer's `stack_map`) the parent of the names workload is 580 pages, measured
/// with `process-steps 4` and `process-steps 7`: four pages over the 576 of the
/// nine tenths. With the layouts and constants of musl (#1073), the pipe that
/// writes 4096 bytes whole (#1112) and batch 65 the parent is 582 pages, measured
/// with `process-steps 4` (582 passes with six, fails with five) and
/// `process-steps 7`: six pages over the 576.
/// With the core dumper (#1001) the first process of the names workload, which
/// pays for the code of the static `posix-procs`, holds 11 pages more of it:
/// code 229 to 236, read-only data 54 to 58 (measured on d681677b8 and the
/// branch, where the base parent is 577 pages). 588 are twelve pages over the
/// 576. With the follow-ups of the core files (#1333: the frame of a handler with
/// `SA_SIGINFO` and the wait for the stop of the other threads) it holds one page
/// more, 589, measured in the full run of batch 104 against 588 on its base.
/// With programs' threads on every CPU (#1289) it holds one page more, 590,
/// measured with `process-steps 4` against 589 on 33a1bd895: the text of the
/// static `posix-procs` grows by 3,244 bytes and crosses a page boundary,
/// about 2.1 KiB of it the placement cases of the probe (procs.c) and the rest
/// the layer. The read-only and writable segments keep their pages.
const SNAPSHOT_BUDGET_GROWTH_PAGES: u64 = 14;
/// The most pages of a process of the names workload whose program's code is
/// there already: every process after the first. A core dumper maps nothing
/// in a process with no dumps on.
const SNAPSHOT_SHARED_CODE_PAGES: u64 = 280;

/// Published concurrent snapshots must preserve the part's memory reserve.
fn check_process_memory_reserve(lines: &[String]) -> Result<(), String> {
    let mut snapshots = 0;
    let mut names_workload = false;
    let mut names_capacity = false;
    for line in lines {
        let capacity = line.starts_with("posix-procs: names quota:")
            || line.starts_with("posix-procs: names capacity memory:");
        names_workload |= line.starts_with("posix-procs: names workload memory:");
        names_capacity |= capacity;
        if let Some(tail) = line.strip_prefix("posix-procs: names worker memory: process ") {
            let mut words = tail.split([' ', ',']).filter(|w| !w.is_empty());
            let process = words.next().and_then(|w| w.parse::<u64>().ok());
            let pages = words.next().and_then(|w| w.parse::<u64>().ok());
            let (Some(process), Some(pages)) = (process, pages) else {
                return Err(format!("malformed process memory snapshot: {line}"));
            };
            if process > 0 && pages > SNAPSHOT_SHARED_CODE_PAGES {
                return Err(format!(
                    "process memory snapshot exceeds its checked budget: {line}"
                ));
            }
            continue;
        }
        let (used, quota) = if line.starts_with("posix-procs: names quota:") {
            let number = |tag| qemu::number_after(std::slice::from_ref(line), tag);
            let (Some(quota), Some(used), Some(remaining), Some(refused), Some(ordinary)) = (
                number("quota "),
                number("used "),
                number("remaining "),
                number("refused stack "),
                number("eighth ordinary stack "),
            ) else {
                return Err(format!("malformed names quota snapshot: {line}"));
            };
            if quota.checked_sub(used) != Some(remaining)
                || u128::from(refused) != (u128::from(remaining) + 1) * 4096
                || ordinary != 65536
            {
                return Err(format!(
                    "names quota probe used an incorrect residual stack: {line}"
                ));
            }
            (Some(used), Some(quota))
        } else if let Some(tail) = line
            .strip_prefix("posix-procs: slow malloc memory: ")
            .or_else(|| line.strip_prefix("posix-procs: fork child malloc memory: "))
            .or_else(|| line.strip_prefix("posix-procs: names workload memory: "))
            .or_else(|| line.strip_prefix("posix-procs: names capacity memory: "))
        {
            (
                tail.split_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u64>().ok()),
                qemu::number_after(std::slice::from_ref(line), "quota "),
            )
        } else {
            continue;
        };
        let (Some(used), Some(quota)) = (used, quota) else {
            return Err(format!("malformed process memory snapshot: {line}"));
        };
        if quota == 0
            || used > quota
            || (!capacity
                && u128::from(used) * 10
                    > u128::from(quota) * 9 + u128::from(SNAPSHOT_BUDGET_GROWTH_PAGES) * 10)
        {
            return Err(format!(
                "process memory snapshot exceeds its checked budget: {line}"
            ));
        }
        snapshots += usize::from(!capacity);
    }
    if names_capacity && !names_workload {
        return Err("names capacity probe printed no seven-worker workload snapshot".into());
    }
    if snapshots == 0 {
        return Err("process probe printed no concurrent memory snapshots".into());
    }
    Ok(())
}

/// The services above the level 30 of the GetLimit client that print their
/// steps in the run, by tag: the process service, the RAM files, the pipes,
/// the entropy driver and the entropy service.
const GETLIMIT_ABOVE: [&str; 5] = ["1", "2", "4", "10", "11"];

/// The bound of the GetLimit ask of a client at level 30, from the lines of
/// the same run: (the member of blocking, the member of interference). The
/// member of blocking is CALL_WAIT_MAX: one round trip, the longest step of
/// the process service, the step of the ask itself, with a room of 10 %. The
/// client is the lowest level of the image, so every service above it, init
/// among them, runs in the middle of its wait; each of them does so once,
/// because the period of the heartbeat (250 ms) is far over the wait
/// (ceil(R/T) is 1). The member of interference is the longest whole step of
/// kind 64 of each such service (its own part and its wait, the heartbeat
/// and the notices) and of init, and for each service the longest step of
/// init that answers its heartbeat (kind 4).
fn getlimit_bound(lines: &[String]) -> Result<(u64, u64), String> {
    let mut interference = 0;
    for tag in GETLIMIT_ABOVE {
        let own = longest_steps(lines, tag)
            .iter()
            .find(|r| r.0 == 64)
            .map_or(0, |r| r.1);
        let wait = wait_of(&longest_waits(lines, tag), 64);
        if own == 0 {
            return Err(format!(
                "the service of tag {tag} printed no step of kind 64"
            ));
        }
        interference += own + wait;
    }
    let init = longest_steps(lines, "6");
    let init_notice = init.iter().find(|r| r.0 == 64).map_or(0, |r| r.1);
    let init_beat = init.iter().find(|r| r.0 == 4).map_or(0, |r| r.1);
    if init_beat == 0 {
        return Err("init printed no step of kind 4".into());
    }
    interference += init_notice + GETLIMIT_ABOVE.len() as u64 * init_beat;
    Ok((CALL_WAIT_MAX, interference))
}

/// The wait of a client at level 30 for GetLimit while two threads at level
/// 10 make loads (`steps_priority` of tests/posix-procs), against the bound
/// of `getlimit_bound` from the lines of the same run, in the run with the
/// phases of the heartbeats as they fall and in the run `grid`, where they
/// all fall together: the clock of the client holds what the services above
/// it do in the middle, so the member of blocking alone is no bound of it.
/// The ask is timed from the moment the client sends it. The service runs
/// above every client and keeps the CPU while its queue holds work, so the
/// client sends only between its busy periods, and the ask waits in the
/// queue behind at most the step that runs. (The level the portions of a
/// load stand at is held by the unit tests of the service, `portion_level`
/// and `portion_slot`.)
fn check_getlimit_wait(lines: &[String]) -> Result<(), String> {
    let wait = qemu::number_after(lines, "posix-procs: getlimit wait max ")
        .ok_or("the priority probe printed no wait of GetLimit")?;
    let (blocking, interference) = getlimit_bound(lines)?;
    let bound = blocking + interference;
    println!(
        "GetLimit at level 30 against SpawnStart at level 10: {wait} ticks of {bound} (blocking {blocking} + interference {interference})"
    );
    if wait > bound {
        return Err(format!(
            "GetLimit at level 30 waited {wait} ticks against a spawn at level 10, past {bound} (blocking {blocking} + interference {interference})"
        ));
    }
    Ok(())
}

/// The steps probe on `machine` with `branches` branches of children. With
/// `grid` the services of the image send their heartbeats at the same
/// instants (the queue of init at its longest); the GetLimit client at level
/// 30 below them waits through their work, and its wait is held against the
/// bound of `getlimit_bound` in both runs.
fn process_steps(machine: &qemu::Machine, branches: u32, grid: bool) -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_SYSROOT").is_none() {
        relibc()?;
    }
    // The files of the image go by its name (rootfs::files_of), so the grid
    // image keeps it.
    let programs = if grid {
        &POSIX_STEPS_GRID_PROGRAMS
    } else {
        &POSIX_STEPS_PROGRAMS
    };
    let image = write_boot_image_with(
        "boot-posix-steps.img",
        programs,
        BOOT_PROFILE,
        &[("STEPS_BRANCHES", &branches.to_string())],
    )?;
    let kernel = probe_kernel(programs)?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::ICOUNT);
    // The probe of the departed process takes a few seconds of the host's
    // clock. A service that does not give back the job of a process that
    // went keeps the probe waiting, and in a guest the service starves (it
    // spins in its maintenance) the probe cannot say so: the run is cut here.
    let outcome = qemu::run_until_staged(
        cmd,
        STEPS_TIMEOUT,
        Some("init: posix-procs ended"),
        Some(qemu::Stage {
            after: "posix-procs: names volley ok",
            until: "posix-procs: names gone ok",
            within: GONE_PROBE_TIMEOUT,
        }),
    )?;
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    let dir = target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log = dir.join(if grid {
        "process-steps-grid.log"
    } else {
        "process-steps.log"
    });
    std::fs::write(&log, outcome.lines.join("\n") + "\n")
        .map_err(|e| format!("{}: {e}", log.display()))?;
    if outcome
        .lines
        .iter()
        .any(|l| l.contains("posix-procs: names volley ok"))
        && !outcome
            .lines
            .iter()
            .any(|l| l.contains("posix-procs: names gone ok"))
    {
        let tail: Vec<&String> = outcome.lines.iter().rev().take(6).collect();
        return Err(format!(
            "the probe of the departed process printed no \"names gone ok\" within {GONE_PROBE_TIMEOUT:?} \
             of the volley: the service does not give back the job of a process that went, or the places \
             stay taken; the last lines, the last first: {tail:?}"
        ));
    }
    qemu::expect_marker(&outcome, "posix-procs: steps done")?;
    qemu::expect_marker(&outcome, "posix-procs: full inode lock steps ok")?;
    qemu::expect_marker(
        &outcome,
        "posix-procs: resource and descriptor exec steps ok",
    )?;
    qemu::expect_marker(&outcome, "posix-procs: timer steps ok")?;
    qemu::expect_marker(&outcome, "posix-procs: shared memory steps ok")?;
    qemu::expect_marker(&outcome, "posix-procs: shared waiters steps ok")?;
    check_share_waiters(&outcome.lines)?;
    check_getlimit_wait(&outcome.lines)?;
    check_process_memory_reserve(&outcome.lines)?;
    for line in names_lines(&outcome.lines)? {
        println!("{line}");
    }
    check_audit_rounds(&outcome.lines)?;
    let rows = longest_steps(&outcome.lines, "1");
    step_line::within_b(
        &outcome.lines,
        "1",
        step_line::Kinds::Only(&[46, 55, 56, 57, 58, 59, 60, 61, 62, 65]),
    )?;
    let ram = longest_steps(&outcome.lines, "2");
    step_line::within_b(
        &outcome.lines,
        "2",
        step_line::Kinds::Only(&[3, 52, 59, 62]),
    )?;
    let pipe = longest_steps(&outcome.lines, "4");
    // The loader serves one fork and reports once: the longest of each kind
    // over all the forks, with its detail.
    let mut loader: Vec<(usize, u64, u64)> = Vec::new();
    for (kind, ticks, detail) in loader_reports(&outcome.lines).into_iter().flatten() {
        match loader.iter_mut().find(|(k, ..)| *k == kind) {
            Some(row) if row.1 >= ticks => {}
            Some(row) => *row = (kind, ticks, detail),
            None => loader.push((kind, ticks, detail)),
        }
    }
    loader.sort();
    if rows.is_empty() {
        return Err("the process service printed no step".into());
    }
    // The volleys armed the crowd, and the clock asked Vouch with every
    // identity session in the channel: Vouch reads the label of the copy
    // from the kernel (object_info LABEL) and stays as short as with no
    // crowd at all.
    let live = qemu::number_after(&outcome.lines, "posix-procs: steps ").unwrap_or(0);
    let vouch = rows.iter().find(|(k, ..)| *k == 21).map_or(0, |r| r.1);
    if vouch == 0 || vouch > VOUCH_TICKS_MAX {
        return Err(format!(
            "the longest Vouch took {vouch} ticks with {live} children, past {VOUCH_TICKS_MAX}"
        ));
    }
    let retained = rows.iter().find(|r| r.0 == 53).map_or(0, |r| r.1);
    if retained == 0 || retained > VOUCH_TICKS_MAX {
        return Err(format!(
            "RetainedLoader took {retained} ticks with {live} children, past {VOUCH_TICKS_MAX} or none"
        ));
    }
    // The resource and descriptor-exec exercise runs while the crowd is live.
    // Every newly introduced dispatch is measured, with the part's 10% reserve.
    for (service, measured, kinds) in [
        // 46 Image, 58 Timer, 59 Queue, 60 Share, 61 ShareGrant, 62 List and
        // 65, the expiry of timers (a notice the service counts apart).
        (
            "process",
            &rows,
            &[46usize, 55, 56, 57, 58, 59, 60, 61, 62, 65][..],
        ),
        // 52 CloneMore: a fork with 1 000 files of the session (stafeto-design#578).
        ("RAM", &ram, &[3usize, 52, 59, 62][..]),
    ] {
        for kind in kinds {
            let ticks = measured.iter().find(|(k, ..)| k == kind).map_or(0, |r| r.1);
            if ticks == 0 || ticks > TERM_B * 9 / 10 {
                return Err(format!(
                    "{service} method {kind} took {ticks} ticks; require a measurement with 10% reserve below B {TERM_B}"
                ));
            }
        }
    }
    // One READ_INTO is a step of the RAM file service at level 40 whose
    // copy is bounded by READ_INTO_MAX; it stays under term B.
    let read_into = ram.iter().find(|(k, ..)| *k == 17).map_or(0, |r| r.1);
    if read_into == 0 || read_into > RAM_STEP_MAX {
        return Err(format!(
            "the RAM file service: READ_INTO took {read_into} ticks, past {RAM_STEP_MAX}: {ram:?}"
        ));
    }
    // Authentication admission, each proof step, effects and notified cleanup
    // are all full service dispatches under the same unchanged term B.
    if let Some((kind, ticks, _)) = ram.iter().find(|(_, ticks, _)| *ticks > RAM_STEP_MAX) {
        return Err(format!(
            "the RAM file service: method {kind} took {ticks} ticks, past {RAM_STEP_MAX}: {ram:?}"
        ));
    }
    // ForkStart makes a process as SpawnStart does and stays within it
    // (5d); the copy of a fork has run, in steps of the loader.
    let longest = |kind: usize| rows.iter().find(|(k, ..)| *k == kind).map_or(0, |r| r.1);
    let (spawn, fork_start, fork_commit) = (longest(22), longest(34), longest(35));
    // Both numbers are the longest of several steps of one run, in different
    // processes, charged as the CPU time of the service thread in ticks; the
    // two make a process by the same code, so they are of one size, and ForkStart
    // has the fewer steps because the loader shares the code of the image on
    // fork. Under icount a given image gives the same pair every run (ten runs
    // here: SpawnStart 11699, ForkStart 10737, no spread, ForkStart 8 per cent
    // lower), and the pair moves from one build or runner to another by the
    // order of a few per cent (CI logs of this branch: SpawnStart 10889 to
    // 11716, ForkStart 10686 to 11696), once to ForkStart 11624 against
    // SpawnStart 11583, 41 ticks (0.35 per cent) over, with no change in the
    // work of either. The tolerance is a twentieth of SpawnStart, some 580
    // ticks, fourteen times that excess. It hides no defect: a ForkStart that
    // lost the sharing or copied pages would be tens of thousands of ticks
    // (about 50600 before the loader copied), and every step stays under term
    // B less 10 per cent in the checks above.
    if fork_start == 0 || fork_commit == 0 || fork_start > spawn + spawn / 20 {
        return Err(format!(
            "ForkStart took {fork_start} ticks and ForkCommit {fork_commit}, SpawnStart {spawn}"
        ));
    }
    // Every step of the process service stays under term B, and the
    // portions of the loads (Create, SpawnStart, ExecStart, ForkStart and
    // the notices that make the next piece) under PORTION_MAX.
    for kind in [1usize, 22, 28, 34, 64] {
        let ticks = longest(kind);
        println!("process service step {kind}: {ticks} of B {TERM_B}, portions {PORTION_MAX}");
        if ticks == 0 || ticks > PORTION_MAX {
            return Err(format!(
                "the process service: kind {kind} took {ticks} ticks, past a portion {PORTION_MAX} (B {TERM_B}) or none"
            ));
        }
    }
    if let Some((kind, ticks, _)) = rows.iter().find(|(_, ticks, _)| *ticks > TERM_B) {
        return Err(format!(
            "the process service: kind {kind} took {ticks} ticks, past B {TERM_B}"
        ));
    }
    check_loader_steps(&outcome.lines)?;
    check_loader_stack(&outcome.lines)?;
    // The five methods of the change jobs (44 to 48) ran among the crowd, and
    // the longest of each stays under term B like every step of the service.
    for kind in 44..=48 {
        let ticks = ram.iter().find(|(k, ..)| *k == kind).map_or(0, |r| r.1);
        if ticks == 0 || ticks > RAM_STEP_MAX {
            return Err(format!(
                "the RAM file service: change method {kind} took {ticks} ticks, none or past {RAM_STEP_MAX}: {ram:?}"
            ));
        }
    }
    // A fork uses CloneExact to copy its retained descriptor list.
    let clone = ram.iter().find(|(k, ..)| *k == 34).map_or(0, |r| r.1);
    if clone == 0 || clone > RAM_STEP_MAX {
        return Err(format!(
            "the RAM file service: CloneExact took {clone} ticks, past {RAM_STEP_MAX}: {ram:?}"
        ));
    }
    // Every step of the pipe service (5e) stays under term B: a copy of
    // one message or page and up to 8 notifications, one description of a session
    // that went, a Clone of up to 32 ends, the cancels, the flags, Stat
    // and Abandon. The probe's role steppipes makes each of them, the
    // first ones at their longest.
    for kind in [2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 54, 55, 65] {
        let ticks = pipe.iter().find(|(k, ..)| *k == kind).map_or(0, |r| r.1);
        if ticks == 0 || ticks > RAM_STEP_MAX {
            return Err(format!(
                "the pipe service: kind {kind} took {ticks} ticks, past {RAM_STEP_MAX} or none: {pipe:?}"
            ));
        }
    }
    for (name, steps, kinds) in [
        ("RAM FIFO", &ram, &[60, 61][..]),
        ("pipe FIFO", &pipe, &[18, 19, 20, 21, 22, 23, 24, 25][..]),
    ] {
        for kind in kinds {
            let ticks = steps.iter().find(|(k, ..)| k == kind).map_or(0, |r| r.1);
            if ticks == 0 || ticks > RAM_STEP_MAX * 9 / 10 {
                return Err(format!(
                    "{name} among {branches} branches: method {kind} took {ticks} ticks, no measurement or insufficient reserve"
                ));
            }
            println!("{name} among {branches} branches: method {kind}, {ticks} ticks");
        }
    }
    // Every kind counts the own part of the step, the heartbeat too: its
    // send to init and the wait for the reply are the wait of the step
    // (below), and a volley of the crowd's processes at a higher level may
    // run in the middle of it.
    if let Some(row) = pipe.iter().find(|r| r.1 > RAM_STEP_MAX) {
        return Err(format!("the pipe service: a step past term B: {row:?}"));
    }
    // The entropy device's driver (tag 10): its own steps, under term B.
    let driver = longest_steps(&outcome.lines, "10");
    step_line::within_b(&outcome.lines, "10", step_line::Kinds::All)?;
    if let Some(row) = driver.iter().find(|r| r.1 > RAM_STEP_MAX) {
        return Err(format!(
            "the entropy device's driver: a step past term B: {row:?}"
        ));
    }
    // The entropy service (tag 11): CLONE for each child of the crowd,
    // whose cost stays the same with the live clones (entropy::CLONE_FULL_MAX
    // bounds it with the table full), and its own steps; every one under term B.
    let entropy = longest_steps(&outcome.lines, "11");
    step_line::within_b(&outcome.lines, "11", step_line::Kinds::All)?;
    let clone = entropy.iter().find(|(k, ..)| *k == 8).map_or(0, |r| r.1);
    if clone == 0 {
        return Err(format!("the entropy service gave no CLONE: {entropy:?}"));
    }
    if let Some(row) = entropy.iter().find(|r| r.1 > RAM_STEP_MAX) {
        return Err(format!("the entropy service: a step past term B: {row:?}"));
    }
    // The waits of all services stay under CALL_WAIT_MAX, the heartbeat's
    // included, so that a growth of a wait shows: its wait is counted until
    // init answers, and in the run `process-steps grid` the image's services
    // send their heartbeats on one grid (rt feature beat-grid, which init's
    // feature `steps-grid` turns on), the worst phase of the queue of init,
    // while the probe's spawns keep init busy. The wait of FinishBinding (ramfs asks the process service) and of
    // the heartbeat of every service must have been counted: without them
    // the accounting of waits is lost and the own parts above would hold the
    // waits again.
    check_waits(
        &outcome.lines,
        &["1", "2", "4", "6", "10", "11"],
        "process-steps",
    )?;
    check_heartbeats(&outcome.lines)?;
    let ram_waits = longest_waits(&outcome.lines, "2");
    let pipe_waits = longest_waits(&outcome.lines, "4");
    if wait_of(&ram_waits, 25) == 0 {
        return Err(format!(
            "the RAM file service: no wait of FinishBinding counted: {ram_waits:?}"
        ));
    }
    if wait_of(&pipe_waits, 64) == 0 {
        return Err(format!(
            "the pipe service: no wait of the heartbeat counted: {pipe_waits:?}"
        ));
    }
    let init = check_init_steps(&outcome.lines)?;
    let rows_waits = longest_waits(&outcome.lines, "1");
    let mut text = String::from("kind method ticks(own) detail wait\n");
    for (kind, ticks, detail) in &loader {
        let name = LOADER_STEP_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map_or("other", |(_, n)| n);
        text += &format!("loader {kind} {name} {ticks} {detail} 0\n");
    }
    for (kind, name, ticks, detail) in ram.iter().map(|(k, t, d)| {
        let name = RAM_STEP_KINDS
            .iter()
            .find(|(n, _)| n == k)
            .map_or("other", |(_, n)| n);
        (k, name, t, d)
    }) {
        let wait = wait_of(&ram_waits, *kind);
        text += &format!("ramfs {kind} {name} {ticks} {detail} {wait}\n");
    }
    for (kind, ticks, detail) in &pipe {
        let name = PIPE_STEP_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map_or("other", |(_, n)| n);
        let wait = wait_of(&pipe_waits, *kind);
        text += &format!("pipe {kind} {name} {ticks} {detail} {wait}\n");
    }
    for (kind, ticks, detail) in &init {
        let name = INIT_STEP_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map_or("other", |(_, n)| n);
        text += &format!("init {kind} {name} {ticks} {detail} 0\n");
    }
    for (kind, ticks, detail) in &rows {
        let name = STEP_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map_or("other", |(_, n)| n);
        let wait = wait_of(&rows_waits, *kind);
        text += &format!("{kind} {name} {ticks} {detail} {wait}\n");
    }
    let path = dir.join(if grid {
        "process-steps-grid.txt"
    } else {
        "process-steps.txt"
    });
    std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
    print!(
        "process steps under icount on {}, {live} children live:\n{text}",
        machine.name
    );
    if let Some((tag, kind, gap, whole)) = widest_gap(&outcome.lines) {
        println!(
            "widest gap between the clock and the CPU time of a step (what ran in the middle and the step is not charged with): {gap} ticks of {whole}, service {tag} kind {kind}"
        );
    }
    println!("C process steps passed: {}", log.display());
    Ok(())
}

/// The widest of the lines `service gap: T kind K G ticks of A` that `rt`
/// prints (feature `step-stats`) when the gap between the clock and the CPU
/// time of a step, less its waits, grows: (tag, kind, gap, whole step).
fn widest_gap(lines: &[String]) -> Option<(String, usize, u64, u64)> {
    lines
        .iter()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [
                "service",
                "gap:",
                tag,
                "kind",
                kind,
                gap,
                "ticks",
                "of",
                whole,
            ] = words.as_slice()
            else {
                return None;
            };
            Some((
                (*tag).to_string(),
                kind.parse().ok()?,
                gap.parse().ok()?,
                whole.parse().ok()?,
            ))
        })
        .max_by_key(|row| row.2)
}

/// `cargo xtask sporadic-probe`: SCHED_SPORADIC in 0.5.0 (tests/sporadic): the
/// options say 0 and -1, every call that would give a thread the policy is
/// refused for root and for a user, and no budget can be bound.
fn sporadic_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&SPORADIC_PROGRAMS)?;
    let image = build_boot_image("boot-sporadic.img", &SPORADIC_PROGRAMS, BOOT_PROFILE)?;
    let output = qemu::on_cpus(4, || {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        run_until(
            cmd,
            Duration::from_secs(120),
            Some("init: posix-procs ended"),
            &kernel.elf,
        )
    })?;
    qemu::expect_marker(
        &output,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    for marker in SPORADIC_MARKERS {
        qemu::expect_marker(&output, marker)?;
    }
    println!("sporadic-probe: ok");
    Ok(())
}

/// `cargo xtask sched-recipe`: the recipe of docs/real-time-programs.md for a
/// control loop beside ordinary threads and programs (tests/sched-recipe), on
/// one CPU and on two, with the row that shows the loop held back without it.
fn sched_recipe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&SCHED_RECIPE_PROGRAMS)?;
    let image = build_boot_image(
        "boot-sched-recipe.img",
        &SCHED_RECIPE_PROGRAMS,
        BOOT_PROFILE,
    )?;
    for cpus in [1, 2] {
        let output = qemu::on_cpus(cpus, || {
            let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
            cmd.args(qemu::HEADLESS);
            // Virtual time on one CPU: the lateness is the system's own.
            if cpus == 1 {
                cmd.args(qemu::ICOUNT);
            }
            run_until(
                cmd,
                Duration::from_secs(120),
                Some("init: posix-procs ended"),
                &kernel.elf,
            )
        })?;
        for line in output.lines.iter().filter(|l| l.starts_with("recipe: ")) {
            println!("{line}");
        }
        qemu::expect_marker(
            &output,
            "init: posix-procs ended: exit code 0, not restarted",
        )?;
        qemu::expect_marker(&output, "recipe: ok")?;
    }
    println!("sched-recipe: ok");
    Ok(())
}

#[cfg(test)]
mod sched_recipe_tests {
    /// The program the page shows is the one the probe's build compiles.
    #[test]
    fn the_example_of_the_page_is_the_compiled_one() {
        let read = |path: &str| std::fs::read_to_string(super::root().join(path)).expect(path);
        let file = read("tests/sched-recipe/example.c");
        let example = &file[file.find("#include").expect("an include")..];
        assert!(read("docs/real-time-programs.md").contains(&format!("```c\n{example}```\n")));
    }
}

/// Runs the guest of the core probe on `programs` with `cpus` CPUs (0: the
/// usual one) and returns its lines and the program its children run.
fn core_run(
    programs: &'static [ImageProgram],
    image: &'static str,
    cpus: usize,
) -> Result<(qemu::Outcome, PathBuf), String> {
    libc_so()?;
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image(image, programs, BOOT_PROFILE)?;
    let output = core_boot(&kernel, &image, cpus, &[], "init: posix-procs ended")?;
    let exe = root()
        .join("target/aarch64-unknown-none")
        .join(BOOT_PROFILE.dir())
        .join("core-probe");
    Ok((output, exe))
}

fn core_boot(
    kernel: &Artifacts,
    image: &Path,
    cpus: usize,
    more: &[String],
    end: &str,
) -> Result<qemu::Outcome, String> {
    let run = || {
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(image));
        cmd.args(qemu::HEADLESS).args(more);
        run_until(cmd, Duration::from_secs(240), Some(end), &kernel.elf)
    };
    if cpus > 0 {
        qemu::on_cpus(cpus, run)
    } else {
        run()
    }
}

/// The dumps the console of a run holds, each written for its owner alone:
/// (PID, file, core).
type Dumps = Vec<(u32, PathBuf, Vec<u8>)>;

fn core_dumps(output: &qemu::Outcome) -> Result<Dumps, String> {
    core_dump::from_log(&output.lines.join("\n"))
        .into_iter()
        .map(|(pid, dump)| {
            let core = dump.map_err(|e| format!("core-probe: the dump of {pid}: {e}"))?;
            let path = root().join(format!("target/core/probe.{pid}"));
            core_dump::write(&path, &core)?;
            Ok((pid, path, core))
        })
        .collect()
}

/// One dump as the check reads it: the backtraces a debugger shows, the
/// number of threads and how many of them stand without registers.
struct Seen {
    text: String,
    threads: usize,
    blank: usize,
}

fn core_backtraces(output: &qemu::Outcome, exe: &Path) -> Result<Vec<Seen>, String> {
    let mut seen = Vec::new();
    for (pid, path, core) in core_dumps(output)? {
        let process = debug_target::read(&core).ok_or("core-probe: a dump is no ELF core")?;
        // The program of a dynamic process lies with those of libc.so.
        let (exe, library) = if process.base == 0 {
            (exe.to_path_buf(), None)
        } else {
            let library = root().join(debug_target::LIBRARY);
            let elf = std::fs::read(&library).map_err(|e| format!("{}: {e}", library.display()))?;
            if debug_target::code_of(&elf) != process.library_code {
                return Err("core-probe: the dump names another build of libc.so".to_owned());
            }
            let first = debug_target::first_address(&elf).ok_or("core-probe: libc.so")?;
            (
                root().join("target/libc-so/probes/core-so"),
                Some((library, process.base - first)),
            )
        };
        if !debug_target::same_code(&exe, process.program_code) {
            return Err(format!(
                "core-probe: the dump of {pid} names another build than {}",
                exe.display()
            ));
        }
        let library = library.as_ref().map(|(p, slide)| (p.as_path(), *slide));
        let out = core_dump::open(&path, &exe, library, true)?
            .output()
            .map_err(|e| format!("core-probe: the debugger: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        println!(
            "core-probe: process {pid}: {} bytes, {} threads\n{text}",
            core.len(),
            process.threads.len()
        );
        seen.push(Seen {
            text,
            threads: process.threads.len(),
            blank: process.threads.iter().filter(|t| t.pc == 0).count(),
        });
    }
    Ok(seen)
}

/// The dumps of the probe, in the order its cases run: the functions each
/// backtrace names, the threads and those without registers.
const CORE_EXPECTED: [(&str, &[&str], usize, usize); 5] = [
    (
        "three threads",
        &[
            "probe_crash",
            "probe_outer",
            "with_threads",
            "probe_waiter",
            "probe_spinner",
        ],
        3,
        0,
    ),
    ("abort", &["abort", "probe_abort", "by_abort", "main"], 1, 0),
    ("stack overflow", &["probe_overflow"], 1, 0),
    (
        "held critical section",
        &["probe_crash", "probe_outer"],
        2,
        1,
    ),
    ("libc.so", &["abort", "so_abort", "main"], 1, 0),
];

fn core_check(dumps: &[Seen]) -> Result<(), String> {
    if dumps.len() != CORE_EXPECTED.len() {
        return Err(format!(
            "core-probe: {} dumps of {}",
            dumps.len(),
            CORE_EXPECTED.len()
        ));
    }
    for (seen, (dump, names, threads, blank)) in dumps.iter().zip(CORE_EXPECTED) {
        for name in names {
            if !seen.text.contains(name) {
                return Err(format!(
                    "core-probe: {dump}: no frame of {name} in a backtrace"
                ));
            }
        }
        if (seen.threads, seen.blank) != (threads, blank) {
            return Err(format!(
                "core-probe: {dump}: {} threads with {} without registers, of {threads} and {blank}",
                seen.threads, seen.blank
            ));
        }
    }
    Ok(())
}

const CORE_MARKERS: [&str; 24] = [
    "core-probe: no core by default ok",
    "core-probe: core file of 3 threads ok",
    "core-probe: a core replaces a file of its name ok",
    "core-probe: a core within RLIMIT_CORE ok",
    "core-probe: a limit inherited through exec ok",
    "core-probe: core of a process with no memory left ok",
    "core-probe: a limit inherited through fork and posix_spawn ok",
    "core-probe: no core after setuid ok",
    "core-probe: core of a user's own program ok",
    "core-probe: no core of a program its caller cannot read ok",
    "core-probe: no core of a set-ID program ok",
    "core-probe: core from a handler on the least stack ok",
    "core-probe: alternate stacks from 12 to 21 KiB ok",
    "core-probe: no core into a pipe ok",
    "core-probe: two crashes at once ok",
    "core-probe: core on the console ok",
    "core-probe: core of abort ok",
    "core-probe: core of a stack overflow ok",
    "core-probe: core past a held critical section ok",
    "core-probe: core of a program with libc.so ok",
    "core-probe: core of a crash beside an exec ok",
    "core-probe: registers of a parked thread ok",
    "core-probe: core of a crash beside the end of a fork ok",
    "core-probe: ok",
];

fn core_passed(output: &qemu::Outcome) -> Result<(), String> {
    qemu::expect_marker(
        output,
        "init: posix-procs ended: exit code 0, not restarted",
    )?;
    for marker in CORE_MARKERS {
        qemu::expect_marker(output, marker)?;
    }
    Ok(())
}

/// The case of /data: a core goes there by default.
fn core_probe_data() -> Result<(), String> {
    libc_so()?;
    let image = write_boot_image_files(
        "boot-core-data.img",
        &CORE_DATA_PROGRAMS,
        BOOT_PROFILE,
        &[],
        Vec::new(),
    )?;
    let kernel = probe_kernel(&CORE_DATA_PROGRAMS)?;
    let disk = std::env::temp_dir().join(format!("stafeto-core-{}.img", unique_id()));
    data_image::make_posix_volume(&disk, 64 << 20)?;
    let output = core_boot(
        &kernel,
        &image,
        0,
        &qemu::store(&disk, None),
        "init: posix-data ended: ",
    );
    let _ = std::fs::remove_file(&disk);
    let output = output?;
    for marker in [
        "core-probe: core under /data ok",
        "init: posix-data ended: exit code 0",
    ] {
        qemu::expect_marker(&output, marker)?;
    }
    Ok(())
}

/// `cargo xtask core-probe`: children of a C program crash. Who leaves a
/// core and who none, the status the parent gets, where the core goes, and
/// the dumps on the console in the host's debugger with every thread's
/// backtrace; then the same on several CPUs, and with /data.
fn core_probe() -> Result<(), String> {
    core_dump::debugger()?;
    let (output, exe) = core_run(&CORE_PROGRAMS, "boot-core.img", 0)?;
    core_passed(&output)?;
    core_check(&core_backtraces(&output, &exe)?)?;
    let (output, _) = core_run(&CORE_PROGRAMS, "boot-core.img", SMP_CPUS)?;
    core_passed(&output)?;
    core_probe_data()?;
    println!("core-probe: ok");
    Ok(())
}

/// The layer that leaves the other threads out of a core, and the one that
/// dumps a process which changed its user, must each fail the probe.
fn core_probe_breaks() -> Result<(), String> {
    core_dump::debugger()?;
    let args = [
        "-p",
        "elfcore",
        "--lib",
        "--features",
        "break-core-note-type",
    ];
    let test = "tests::no_note_of_stafeto_has_a_type_a_debugger_knows";
    caught::host_break(&args, test, "note type 0x1")?;
    println!("core-probe breaks: break-core-note-type is caught by {test}");
    let (output, exe) = core_run(&CORE_BREAK_PROGRAMS, "boot-core-break.img", 0)?;
    match core_check(&core_backtraces(&output, &exe)?) {
        Err(why) if why.contains("probe_waiter") => {
            println!("core-probe breaks: break-core-one-thread fails ({why}), as it must");
        }
        other => {
            return Err(format!(
                "core-probe breaks: break-core-one-thread was not caught: {other:?}"
            ));
        }
    }
    let (output, _) = core_run(&CORE_CREDENTIALS_BREAK_PROGRAMS, "boot-core-break.img", 0)?;
    let passed = |marker: &str| output.lines.iter().any(|line| line.contains(marker));
    if !passed("core-probe: a core within RLIMIT_CORE ok")
        || !passed("core-probe: check failed")
        || passed("core-probe: no core after setuid ok")
    {
        return Err("core-probe breaks: break-core-credentials was not caught".to_owned());
    }
    println!("core-probe breaks: break-core-credentials fails the case after setuid, as it must");
    let (output, _) = core_run(&CORE_NO_WAIT_BREAK_PROGRAMS, "boot-core-break.img", 0)?;
    let passed = |marker: &str| output.lines.iter().any(|line| line.contains(marker));
    if !passed("core-probe: core of a crash beside the end of a fork ok")
        || !passed("core-probe: 1 threads in the core with no memory left")
        || passed("core-probe: core of a process with no memory left ok")
    {
        return Err("core-probe breaks: break-core-no-wait was not caught".to_owned());
    }
    println!(
        "core-probe breaks: break-core-no-wait fails the case with no memory left, as it must"
    );
    for (programs, name, before, words, case) in [
        (
            &CORE_STOP_SCAN_BREAK_PROGRAMS,
            "break-core-stop-scan",
            "core-probe: core of a program with libc.so ok",
            "core-probe: an exec went past a crash beside it",
            "core-probe: core of a crash beside an exec ok",
        ),
        (
            &CORE_PARK_BREAK_PROGRAMS,
            "break-core-park-unpublished",
            "core-probe: core of a crash beside an exec ok",
            "threads with registers beside a parked one",
            "core-probe: registers of a parked thread ok",
        ),
        (
            &CORE_SIGINFO_INLINE_BREAK_PROGRAMS,
            "break-siginfo-inline",
            "core-probe: no core of a set-ID program ok",
            "core-probe: abort on the least stack: status",
            "core-probe: core from a handler on the least stack ok",
        ),
        (
            &CORE_ALTSTACK_BREAK_PROGRAMS,
            "break-altstack-unchecked",
            "core-probe: core from a handler on the least stack ok",
            "core-probe: chain 0 on",
            "core-probe: alternate stacks from 12 to 21 KiB ok",
        ),
        (
            &CORE_STOP_RETRY_BREAK_PROGRAMS,
            "break-core-stop-retry",
            "core-probe: core of a crash beside an exec ok",
            "core-probe: 1 threads in the core beside a fork",
            "core-probe: core of a crash beside the end of a fork ok",
        ),
    ] {
        let (output, _) = core_run(programs, "boot-core-break.img", 0)?;
        let passed = |marker: &str| output.lines.iter().any(|line| line.contains(marker));
        if !passed(before) || !passed(words) || passed(case) {
            return Err(format!("core-probe breaks: {name} was not caught"));
        }
        println!("core-probe breaks: {name} fails its case, as it must");
    }
    Ok(())
}

/// What the probe prints when each of its stages held.
const SPORADIC_MARKERS: [&str; 5] = [
    "sporadic: the options, SS_REPL_MAX and the range of SCHED_SPORADIC ok",
    "sporadic: root: every call that would give the policy is refused ok",
    "sporadic: user: every call that would give the policy is refused ok",
    "sporadic: no thread has a budget: the other policies and their parameters round trip ok",
    "sporadic: ok",
];

/// The break of the probe of the creator's wait: the layer's `start` waits
/// for the new thread to set itself up, as `pthread_create` did before the
/// creator entered the thread itself. The first half (the new thread below a
/// spinner) must fail, and the probe must not reach its end.
fn relibc_threads_break_probe() -> Result<(), String> {
    relibc()?;
    let kernel = probe_kernel(&RELIBC_THREADS_BREAK_PROGRAMS)?;
    let image = build_boot_image(
        "boot-relibc-threads-break.img",
        &RELIBC_THREADS_BREAK_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until(
        cmd,
        RELIBC_THREADS_TIMEOUT,
        Some("init: relibc-threads ended"),
        &kernel.elf,
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: pthread_create of a thread below a spinner returned only after",
    )?;
    if output
        .lines
        .iter()
        .any(|line| line.contains("pthread_create does not wait for a thread below a spinner ok"))
    {
        return Err("relibc-threads break-create-waits-child: the first half passed".to_owned());
    }
    println!("relibc-threads break-create-waits-child: the first half failed, as it must");
    Ok(())
}

/// The deliberate breaks of relibc (a local clone) under the rows of the thread
/// timers, each with the line its row then says. `break-timer-gone`: a call
/// answers for a timer deleted between its two holds of the lock.
const TIMER_GONE_BREAK: (&str, &str) = (
    "break-timer-gone",
    "relibc-threads: a call on a timer deleted under it returned 0",
);
/// `break-timer-section`: the lock is taken with no section, so a signal is
/// delivered inside it.
const TIMER_SECTION_BREAK: (&str, &str) = (
    "break-timer-section",
    "relibc-threads: a handler that calls a timer function while its thread holds the timers' lock did not return",
);

/// `cargo xtask relibc-threads break-timer-gone` and `break-timer-section`: one
/// break in a run of xtask, since a run builds the probe once.
fn relibc_threads_timer_break((feature, said): (&str, &str)) -> Result<(), String> {
    if std::env::var_os("STAFETO_RELIBC_LOCAL").is_none() {
        return Err(format!(
            "relibc-threads {feature} needs STAFETO_RELIBC_LOCAL"
        ));
    }
    // SAFETY: xtask is single-threaded here; the child builds read the variable.
    unsafe { std::env::set_var("STAFETO_RELIBC_PROBE_BREAK", feature) };
    let booted = relibc_threads_boot_on(&qemu::VIRT);
    // SAFETY: as above.
    unsafe { std::env::remove_var("STAFETO_RELIBC_PROBE_BREAK") };
    if !booted?.lines.iter().any(|line| line.contains(said)) {
        return Err(format!("{feature} was not caught"));
    }
    println!("relibc-threads {feature}: caught: {said}");
    Ok(())
}

/// `cargo xtask relibc-threads breaks`: the rules of the lazy stacks, each with a break of the layer
/// that the row of the probe built for it must catch. The probe runs on the layer with
/// `break-stack-top-cold` (the top 64 KiB of a stack wait for their touch), `break-stack-no-bus` (a
/// touch the quota cannot pay for is SIGSEGV) and `break-realtime-lazy` (a thread of real time keeps
/// its stack lazy), with `break-lock-ended-stack` (`mlockall` takes frames for the stack of a thread
/// that was joined), with `break-mmap-ended-stack` (a mapping at the limit
/// does not take the stacks of joined threads back), and with `break-async-cancel` (a request of cancellation does not reach a thread
/// that computes with the asynchronous type): the row of the break fails (a line `check failed` and no `ok` line of the row),
/// and the row before it passes.
fn relibc_threads_lazy_breaks() -> Result<(), String> {
    // The kernel's rule for the time of the interrupted code, on the host.
    caught::host_break(
        &[
            "-p",
            "kcore",
            "--lib",
            "--features",
            "break-entry-skip-once",
        ],
        "upcall::tests::the_interrupted_code_has_its_own_time_before_the_next_entry",
        "preempted before its time: the entry came",
    )?;
    println!("relibc-threads breaks: break-entry-skip-once is caught");
    upcall_window_breaks()?;
    relibc()?;
    const STREAM: &str =
        "relibc-threads: a stream longer than a delivery takes ends with no further send ok";
    const GOES_ON: &str =
        "relibc-threads: the code a stream of signals interrupts goes on between the entries ok";
    const LIMITS_BEFORE: &str =
        "relibc-threads: a thread above its creator does not wait for the creator ok";
    // A break of the layer is a feature of the probe's program, a break of the kernel is its
    // variant.
    for (feature, kernel_break, before, row) in [
        (
            "break-stack-top-cold",
            None,
            "relibc-threads: a thread ran on the stack given to pthread_attr_setstack",
            "relibc-threads: 4 stacks of 8 MiB and 16 of 2 MiB hold",
        ),
        (
            "break-stack-no-bus",
            None,
            "relibc-threads: a touch takes the frame of its page alone, and the guard below the stack faults with SIGSEGV ok",
            "relibc-threads: a touch the quota cannot pay for is SIGBUS with BUS_ADRERR",
        ),
        (
            "break-realtime-lazy",
            None,
            "relibc-threads: under mlockall(MCL_FUTURE) a stack has all its frames from the start ok",
            "relibc-threads: a stack has all its frames and no touch enters the kernel with an explicit SCHED_FIFO or SCHED_RR",
        ),
        (
            "break-lock-ended-stack",
            None,
            "relibc-threads: under mlockall(MCL_FUTURE) a stack has all its frames from the start ok",
            "relibc-threads: mlockall(MCL_CURRENT) takes no frames for the stack of a joined thread ok",
        ),
        (
            "break-mmap-ended-stack",
            None,
            "relibc-threads: under mlockall(MCL_FUTURE) pthread_create reclaims the stack of an ended thread ok",
            "relibc-threads: mmap takes the frames of joined threads' stacks at the limit ok",
        ),
        (
            "break-async-cancel",
            None,
            "relibc-threads: a spin lock held below its waiter is waited for",
            "relibc-threads: a busy thread with asynchronous cancellation is cancelled",
        ),
        ("break-limit-no-entry", None, LIMITS_BEFORE, STREAM),
        (
            "break-raise-not-owed",
            None,
            GOES_ON,
            "relibc-threads: raise returns after its handler while lower signals keep coming ok",
        ),
        (
            "break-entry-forgets-note",
            None,
            GOES_ON,
            "relibc-threads: raise returns after its handler while lower signals keep coming ok",
        ),
        (
            "break-entry-no-skip",
            Some(Variant::EntryNoSkip),
            STREAM,
            GOES_ON,
        ),
    ] {
        let features: &'static [&'static str] = Box::leak(Box::new([feature]));
        let mut programs = RELIBC_THREADS_PROGRAMS;
        if kernel_break.is_none() {
            programs[4].3 = features;
        }
        let programs: &'static [ImageProgram] = Box::leak(Box::new(programs));
        let kernel = match kernel_break {
            Some(variant) => build(variant)?,
            None => probe_kernel(programs)?,
        };
        let image = build_boot_image("boot-relibc-threads-break.img", programs, BOOT_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let output = run_until(
            cmd,
            RELIBC_THREADS_TIMEOUT,
            Some("init: relibc-threads ended"),
            &kernel.elf,
        )?;
        qemu::expect_marker(&output, before)?;
        let failed = output
            .lines
            .iter()
            .any(|line| line.contains("relibc-threads: check failed at line"));
        let passed = output.lines.iter().any(|line| line.contains(row));
        let finished = output
            .lines
            .iter()
            .any(|line| line.contains("relibc-threads: ok"));
        if !failed || passed || finished {
            return Err(format!(
                "relibc-threads breaks: {feature} was not caught by its row"
            ));
        }
        println!("relibc-threads breaks: {feature} fails its row, as it must");
    }
    Ok(())
}

/// The boot of relibc-threads, to its end.
fn relibc_threads_boot_on(machine: &qemu::Machine) -> Result<qemu::Outcome, String> {
    relibc()?;
    let kernel = probe_kernel(&RELIBC_THREADS_PROGRAMS)?;
    let image = build_boot_image(
        "boot-relibc-threads.img",
        &RELIBC_THREADS_PROGRAMS,
        BOOT_PROFILE,
    )?;
    let mut cmd = qemu::command(machine, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    // Stops on any end, so that a failure shows at once.
    run_until(
        cmd,
        RELIBC_THREADS_TIMEOUT,
        Some("init: relibc-threads ended"),
        &kernel.elf,
    )
}

fn relibc_threads_probe(machine: &qemu::Machine) -> Result<(), String> {
    const ENDED: &str = "init: relibc-threads ended: exit code 0, not restarted";
    let output = relibc_threads_boot_on(machine)?;
    qemu::expect_marker(&output, ENDED)?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a refused periodic notice is given soon ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a handler calls timer functions while its thread is in one ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a held caller reads at most one interval ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a call on a timer deleted under it is refused ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a thread ran on the stack given to pthread_attr_setstack",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: 300 rounds of fflush(NULL) among streams that open and close ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: robust mutexes: owner death, consistent, not recoverable ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a busy thread with asynchronous cancellation is cancelled",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a request acts when asynchronous cancellation is enabled ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: pthread_join of an ended thread acts on a pending request ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: timed waits across a second end at their deadline ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: an unlock of a PRIO_INHERIT mutex wakes one waiter, the mutex goes by level ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a thread that lowers itself first thing runs below its creator",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: 4 stacks of 8 MiB and 16 of 2 MiB hold",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a touch takes the frame of its page alone, and the guard below the stack faults with SIGSEGV ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a touch the quota cannot pay for is SIGBUS with BUS_ADRERR",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: mlockall(MCL_CURRENT) takes no frames for the stack of a joined thread ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a SCHED_FIFO caller locks its memory right after it joins a thread below it ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: under mlockall(MCL_FUTURE) pthread_create reclaims the stack of an ended thread ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: mlockall(MCL_CURRENT) gives the stacks of the threads all their frames ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: under mlockall(MCL_FUTURE) a stack has all its frames from the start ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a stack has all its frames and no touch enters the kernel with an explicit SCHED_FIFO or SCHED_RR, once its thread goes to one, and when it inherits one ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a thread lowered by another thread runs at its new level when woken",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: the timer of a thread that another thread raised fires at its new level",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a handler that sleeps leaves the deadline of the wait it interrupted",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: pthread_create does not wait for a thread below a spinner ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a thread above its creator does not wait for the creator ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: a refused start of a thread is EAGAIN and leaves no place behind ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: 300 threads and 100 timers over a table of 64 places, then a timer and a thread, and the places are back ok",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: the notices of a timer run in order and one at a time",
    )?;
    qemu::expect_marker(
        &output,
        "relibc-threads: the main thread works at its base level",
    )?;
    qemu::expect_marker(&output, "relibc-threads: ok")?;
    println!("relibc pthread guest probe passed");
    Ok(())
}

/// The threads probe runs about 10^5 turns of each object on TCG.
const RELIBC_THREADS_TIMEOUT: Duration = Duration::from_secs(240);

fn busybox_probe() -> Result<(), String> {
    relibc()?;
    if std::env::var_os("STAFETO_BUSYBOX_ROOT").is_none() {
        busybox_build()?;
    }
    let kernel = probe_kernel(&BUSYBOX_PROGRAMS)?;
    let image = build_boot_image("boot-busybox.img", &BUSYBOX_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: busybox-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    qemu::expect_marker(&output, "stafeto ramfs")?;
    image_has_notices(&image)?;
    notices::image_has_package_notices(&image, "boot-busybox.img", "busybox")?;
    println!(
        "BusyBox cat guest probe passed, {NOTICES}, {BUSYBOX_LICENSE} and {BUSYBOX_SOURCE} in its image"
    );
    Ok(())
}

fn ash_probe() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    let kernel = probe_kernel(&ASH_PROGRAMS)?;
    let image = build_boot_image("boot-ash.img", &ASH_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: busybox-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    expect_ash_names(&output.lines)?;
    // An ordinary set of commands is no long spell of overruns.
    if let Some(line) = output.lines.iter().find(|l| init_lines::spell_line(l)) {
        return Err(format!("init told of a spell of overruns: {line:?}"));
    }
    println!("BusyBox ash builtin guest probe passed");
    Ok(())
}

/// What the script of the ash probe (tests/busybox/src/main.rs) prints after
/// `shell-ready`: a file moved, read back and removed, a directory made, a
/// listing of `/tmp` with the directory just made and the node of the image,
/// the directory removed, a link read back, the mode `chmod` set.
const ASH_NAMES_OUTPUT: [&str; 10] = [
    "a-gone",
    "x",
    "b-gone",
    "d-made",
    "d",
    "probe",
    "d-gone",
    "b",
    "mode -rw-------",
    "init: busybox-probe ended: exit code 0, not restarted",
];

/// The lines of the guest after `shell-ready` are exactly those of the
/// script, in order.
fn expect_ash_names(lines: &[String]) -> Result<(), String> {
    let at = lines
        .iter()
        .position(|line| line == "shell-ready")
        .ok_or_else(|| {
            format!(
                "no shell-ready; last lines: {:?}",
                &lines[lines.len().saturating_sub(8)..]
            )
        })?;
    let got = init_lines::without(&lines[at + 1..]);
    if got.len() >= ASH_NAMES_OUTPUT.len()
        && got
            .iter()
            .zip(ASH_NAMES_OUTPUT)
            .all(|(line, want)| line == want)
    {
        Ok(())
    } else {
        Err(format!(
            "the ash script printed {:?}, wanted {:?}",
            got.iter()
                .take(ASH_NAMES_OUTPUT.len() + 2)
                .collect::<Vec<_>>(),
            ASH_NAMES_OUTPUT
        ))
    }
}

/// The 9 of those 112 that neither BusyBox, nor the ready-made utilities of
/// tools/build-ready-utils.py, nor the shell has: they wait for services (at,
/// batch and lp for the daemons of scheduling and printing, mailx for mail, the
/// locale and message tools for locales). Nothing of our own stands in for
/// them (the report names ready implementations).
const XCU_MISSING: [&str; 9] = [
    "at",
    "batch",
    "gettext",
    "locale",
    "localedef",
    "lp",
    "mailx",
    "msgfmt",
    "ngettext",
];

/// The 112 utilities POSIX.1-2024 XCU requires (the pages whose SYNOPSIS
/// carries no option code, and `df ls ps xargs pr tabs sh`, whose option
/// codes mark a part of the forms): each answers `command -v` in the shell.
const XCU_UTILITIES: [&str; 112] = [
    "alias",
    "at",
    "awk",
    "basename",
    "batch",
    "bc",
    "cat",
    "cd",
    "chgrp",
    "chmod",
    "chown",
    "cksum",
    "cmp",
    "comm",
    "command",
    "compress",
    "cp",
    "crontab",
    "csplit",
    "cut",
    "date",
    "dd",
    "df",
    "diff",
    "dirname",
    "du",
    "echo",
    "ed",
    "env",
    "expand",
    "expr",
    "false",
    "file",
    "find",
    "fold",
    "gencat",
    "getconf",
    "getopts",
    "gettext",
    "grep",
    "hash",
    "head",
    "iconv",
    "id",
    "join",
    "kill",
    "ln",
    "locale",
    "localedef",
    "logger",
    "logname",
    "lp",
    "ls",
    "m4",
    "mailx",
    "mesg",
    "mkdir",
    "mkfifo",
    "msgfmt",
    "mv",
    "newgrp",
    "ngettext",
    "nice",
    "nohup",
    "od",
    "paste",
    "patch",
    "pathchk",
    "pax",
    "pr",
    "printf",
    "ps",
    "pwd",
    "read",
    "readlink",
    "realpath",
    "renice",
    "rm",
    "rmdir",
    "sed",
    "sh",
    "sleep",
    "sort",
    "split",
    "strings",
    "stty",
    "tabs",
    "tail",
    "tee",
    "test",
    "time",
    "timeout",
    "touch",
    "tput",
    "tr",
    "true",
    "tsort",
    "tty",
    "ulimit",
    "umask",
    "unalias",
    "uname",
    "uncompress",
    "unexpand",
    "uniq",
    "uudecode",
    "uuencode",
    "wait",
    "wc",
    "write",
    "xargs",
    "zcat",
];

/// The commands of the utilities' dialog and the lines each must print
/// (a whole line; "=" before a text: the line trimmed is it; "~": the line
/// contains it). A command is shorter than the 255 characters of a line of
/// the terminal.
const UTILITY_DIALOG: &[(&str, &[&str])] = &[
    (
        r#"printf 'b\na\nb\n' | sort | uniq -c | sed 's/^ *//'"#,
        &[r#"1 a"#, r#"2 b"#],
    ),
    (
        r#"echo a:b:c | cut -d: -f2; echo abc | tr a-c A-C"#,
        &[r#"b"#, r#"ABC"#],
    ),
    (
        r#"awk 'BEGIN{print 6*7}'; echo 'x 5' | awk '{print $2+1}'"#,
        &[r#"42"#, r#"6"#],
    ),
    (
        r#"expr 2 + 3; basename /a/b.c .c; dirname /a/b/c"#,
        &[r#"5"#, r#"b"#, r#"/a/b"#],
    ),
    (
        r#"echo hi | tee /tmp/t1 >/dev/null; cp /tmp/t1 /tmp/t2; cmp /tmp/t1 /tmp/t2; echo cmp:$?"#,
        &[r#"cmp:0"#],
    ),
    (
        r#"echo other > /tmp/t3; diff /tmp/t1 /tmp/t3 >/dev/null; echo diff:$?"#,
        &[r#"diff:1"#],
    ),
    (
        r#"echo a b c | xargs -n1 echo | wc -l; find /etc -name motd"#,
        &[r#"=3"#, r#"/etc/motd"#],
    ),
    (
        r#"echo abcdef | fold -w 3; printf '1 2\n2 3\n' | tsort"#,
        &[r#"abc"#, r#"def"#, r#"1"#, r#"2"#, r#"3"#],
    ),
    (r#"echo hello | cksum"#, &[r#"3015617425 6"#]),
    (
        r#"dd if=/dev/urandom bs=1 count=5 2>/dev/null | wc -c; printf 'ab' | od -An -tx1"#,
        &[r#"=5"#, r#"=61 62"#],
    ),
    (
        r#"uname -s; id -u; id -un"#,
        &[r#"stafeto"#, r#"0"#, r#"root"#],
    ),
    // The version of the workspace manifest is the release field.
    (
        r#"uname -a; uname -m"#,
        &[
            concat!("~stafeto stafeto ", env!("CARGO_PKG_VERSION"), " "),
            r#"aarch64"#,
        ],
    ),
    // The shell starts with TERM in its environment: the variable the
    // command sets and the one it had are both there.
    (
        r#"env A=1 env | grep -c -e '^A=1$' -e '^TERM=xterm-256color$'"#,
        &[r#"=2"#],
    ),
    (
        r#"echo 3+4 | bc; printf 'a\nb\n' > /tmp/ed1; printf '1d\nw\nq\n' | ed -s /tmp/ed1; cat /tmp/ed1"#,
        &[r#"7"#, r#"b"#],
    ),
    (
        r#"echo hello | uuencode x | uudecode -o /tmp/uu; cat /tmp/uu"#,
        &[r#"hello"#],
    ),
    (
        r#"printf 'abc\000defgh\000' | strings; printf 'a 1\nb 2\nc 3\n' > /tmp/j1"#,
        &[r#"defgh"#],
    ),
    (
        r#"split -l 1 /tmp/j1 /tmp/sp_; ls /tmp | grep -c '^sp_'"#,
        &[r#"=3"#],
    ),
    (
        r#"realpath /tmp/../etc; printf '1\n2\n3\n' | tail -n 1; printf '1\n2\n3\n' | head -n 1"#,
        &[r#"/etc"#, r#"3"#, r#"1"#],
    ),
    (
        r#"printf 'a\nb\n' > /tmp/c1; printf 'b\nc\n' > /tmp/c2; comm -12 /tmp/c1 /tmp/c2; paste -d, /tmp/c1 /tmp/c2"#,
        &[r#"b"#, r#"a,b"#, r#"b,c"#],
    ),
    (
        r#"printf 'a\tb\n' | expand | wc -c; printf 'a       b\n' | unexpand -a | wc -c"#,
        &[r#"=10"#, r#"=4"#],
    ),
    (
        r#"chown user /tmp/t1; chgrp user /tmp/t1; ls -l /tmp/t1 | awk '{print $3,$4}'"#,
        &[r#"user user"#],
    ),
    (
        r#"mkfifo /tmp/ff; test -p /tmp/ff && echo fifo-ok; nohup echo nohup-ok > /tmp/nh 2>/dev/null; cat /tmp/nh"#,
        &[r#"fifo-ok"#, r#"nohup-ok"#],
    ),
    (
        r#"time true 2>&1 | grep -c real; kill -0 $$; echo kill:$?"#,
        &[r#"=1"#, r#"kill:0"#],
    ),
    (
        r#"tty; stty -a >/dev/null; echo stty:$?"#,
        &[r#"/dev/console"#, r#"stty:0"#],
    ),
    // The ready-made utilities BusyBox lacks: sbase's getconf, join
    // and pathchk, toybox's file and iconv, ncompress's compress.
    (
        r#"getconf PATH; getconf PAGESIZE"#,
        &[r#"/bin:/usr/bin"#, r#"4096"#],
    ),
    (
        r#"getconf ARG_MAX; getconf NGROUPS_MAX"#,
        &[r#"=131072"#, r#"=32"#],
    ),
    (r#"getconf PATH_MAX /"#, &[r#"=4096"#]),
    (
        r#"printf 'a 1\nb 2\n' > /tmp/jn1; printf 'a x\nb y\n' > /tmp/jn2; join /tmp/jn1 /tmp/jn2"#,
        &[r#"a 1 x"#, r#"b 2 y"#],
    ),
    (
        r#"pathchk -p /tmp/ok; echo pathchk-ok:$?; pathchk -p '/tmp/a b' 2>/dev/null; echo pathchk-bad:$?"#,
        &[r#"pathchk-ok:0"#, r#"pathchk-bad:1"#],
    ),
    (
        r#"file /etc /etc/motd"#,
        &[r#"~/etc: "#, r#"~/etc/motd: ASCII text"#],
    ),
    (
        r#"printf 'caf\303\251\n' | iconv -f UTF-8 -t ISO-8859-1 | od -An -tx1"#,
        &[r#"=63 61 66 e9 0a"#],
    ),
    (
        r#"echo hello > /tmp/cz; compress -f /tmp/cz; ls /tmp/cz.Z; head -c3 /tmp/cz.Z | od -An -tx1; compress -dc /tmp/cz.Z; zcat /tmp/cz.Z"#,
        &[r#"/tmp/cz.Z"#, r#"=1f 9d 8e"#, r#"hello"#, r#"hello"#],
    ),
    // The second wave: chimerautils' csplit, gencat, m4 and write,
    // nbase's pr, paxmirabilis' pax, util-linux's newgrp and ncurses' tput
    // and tabs.
    (
        r#"echo 'hello X, eval(6*7)' | m4 -DX=world"#,
        &[r#"hello world, 42"#],
    ),
    (
        r#"mkdir -p /tmp/px /tmp/px2; echo packed > /tmp/px/a; (cd /tmp/px; pax -w a > /tmp/px.tar); (cd /tmp/px2; pax -r -f /tmp/px.tar; cat a); pax -f /tmp/px.tar"#,
        &[r#"packed"#, r#"a"#],
    ),
    (
        r#"printf 'a\nb\nc\nd\n' > /tmp/cs; csplit -f /tmp/cs. /tmp/cs 3; cat /tmp/cs.01"#,
        &[r#"4"#, r#"4"#, r#"c"#, r#"d"#],
    ),
    (
        r#"printf 'one\ntwo\n' > /tmp/pr1; pr -t -n /tmp/pr1"#,
        &["=1\tone", "=2\ttwo"],
    ),
    (
        r#"printf '$set 1\n1 Hello catalog\n' > /tmp/m.msg; gencat /tmp/m.cat /tmp/m.msg; echo gencat:$?; od -An -tx1 /tmp/m.cat | head -1"#,
        &[
            r#"gencat:0"#,
            r#"=ff 88 ff 89 00 00 00 01 00 00 00 26 00 00 00 0c"#,
        ],
    ),
    (r#"id -g; newgrp -c 'id -g' user"#, &[r#"0"#, r#"100"#]),
    (
        r#"echo hello-write | write user; echo write:$?"#,
        &[r#"~Message from user@"#, r#"~hello-write"#, r#"write:0"#],
    ),
    (
        r#"tput colors; COLUMNS=100 tput cols; TERM=vt100 tput cols"#,
        &[r#"256"#, r#"100"#, r#"80"#],
    ),
    (r#"COLUMNS=40 tabs -8 | wc -c"#, &[r#"=55"#]),
    (
        r#"logname; /libexec/login-probe login"#,
        &[
            r#"user"#,
            r#"~login-probe: getlogin user"#,
            r#"~login-probe: getlogin_r 0 user"#,
            r#"login-probe: getlogin and getlogin_r agree: ok"#,
            r#"login-probe: getlogin_r with a buffer of 2 bytes gives ERANGE: ok"#,
            r#"login-probe: 0 failures"#,
        ],
    ),
    (
        r#"logger -t tagx hello-journal; /libexec/login-probe syslog"#,
        &[
            r#"~login-probe: setlogmask returned 255"#,
            r#"login-probe: syslog written"#,
        ],
    ),
    (
        r#"grep -c tagx /var/log/messages; grep -c hidden /var/log/messages; grep -c shown /var/log/messages"#,
        &[r#"=1"#, r#"=0"#, r#"=2"#],
    ),
    (
        r#"grep -c 'probe\[[0-9]*\]: shown 2' /var/log/messages; grep -c 'after-close 4' /var/log/messages"#,
        &[r#"=1"#, r#"=1"#],
    ),
    // The habits of ls, du and df (BusyBox's defconfig features, and the
    // /proc they read): names in order, the date of `ls -l`, no error of du
    // on /proc by an absolute or a relative path, df's file systems from
    // /proc/mounts.
    (
        r#"mkdir /tmp/lsd; touch /tmp/lsd/b /tmp/lsd/a /tmp/lsd/c; ls /tmp/lsd | tr '\n' ' '; echo; ls -r /tmp/lsd | tr '\n' ' '; echo"#,
        &[r#"=a b c"#, r#"=c b a"#],
    ),
    (
        r#"ls -l /tmp/lsd | awk 'NR>1 {print $NF}' | tr '\n' ' '; echo; ls -l /tmp/lsd/a | awk '{print NF}'; ls -lt /tmp/lsd | wc -l"#,
        &[r#"=a b c"#, r#"=9"#, r#"=4"#],
    ),
    (
        r#"cd /; du 2>&1 | grep -c '^du:'; du /proc 2>&1 | grep -c '^du:'; du -s /bin | awk '$2=="/bin" && $1>0 {print "du-s-ok"}'; du -sh /bin | awk '$1~/[MK]$/ {print "du-h-ok"}'"#,
        &[r#"=0"#, r#"=0"#, r#"du-s-ok"#, r#"du-h-ok"#],
    ),
    (
        r#"cd /proc; du -a . 2>&1 | grep -c '^du:'; cd /; du /etc/../proc 2>&1 | grep -c '^du:'; du -s /tmp /bin | wc -l"#,
        &[r#"=0"#, r#"=0"#, r#"=2"#],
    ),
    (
        r#"df >/dev/null 2>&1; echo df:$?; df | awk 'NR==2 {print $1, $NF}'; df -h | awk 'NR==2 {print $NF}'; df -k /tmp | awk 'NR==2 {print $6}'; head -1 /proc/mounts"#,
        &[
            r#"df:0"#,
            r#"ramfs /"#,
            r#"/"#,
            r#"/"#,
            r#"ramfs / ramfs rw 0 0"#,
        ],
    ),
    // An applet the shell runs itself leaves its state in the shared buffer
    // of BusyBox, and ps, forked by the shell, reads it: the shell image
    // forks ls and cat.
    (
        r#"ls / >/dev/null; cat -v /etc/passwd >/dev/null; ls /missing 2>/dev/null; ps -o comm | head -1; ps | head -1"#,
        &[r#"COMMAND"#, r#"~PID"#],
    ),
    (
        r#"/libexec/login-probe utmpx"#,
        &[
            r#"login-probe: entries at the start 0"#,
            r#"login-probe: 0 failures"#,
        ],
    ),
    // stafeto-design#631: crypt gives NULL, never a string that equals a
    // short password field; every account is locked in /etc/shadow; newgrp
    // refuses a user with a password of 1024 bytes.
    (
        r#"/libexec/crypt-probe crypt"#,
        &[
            r#"crypt-probe: a key of 257 to 1024 bytes against *, !, x, an empty field and a borrowed $6$ salt is refused: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
    (
        r#"/libexec/crypt-probe accounts"#,
        &[
            r#"crypt-probe: every entry of /etc/shadow is locked with !: ok"#,
            r#"crypt-probe: a prefix of an account name finds nothing with getpwnam, getgrnam and getspnam: ok"#,
            r#"crypt-probe: a prefix of a group name finds nothing with getpwnam, getgrnam and getspnam: ok"#,
            r#"crypt-probe: the empty name finds nothing: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
    (
        r#"/libexec/crypt-probe newgrp"#,
        &[
            r#"crypt-probe: newgrp as user refuses a password of 1024 bytes: ok"#,
            r#"crypt-probe: 0 failures"#,
        ],
    ),
];

/// Types `command` and waits for the lines `lines` and the prompt.
fn dialog_command(run: &mut qemu::Run, command: &str, lines: &[&str]) -> Result<(), String> {
    dialog_command_within(run, command, lines, DIALOG_STEP)
}

/// `dialog_command` with `wait` for each line the command answers with, for
/// a command that computes for seconds: how long a loop of awk takes depends
/// on the runner and on the layout of the program, which moves it by a fifth
/// without a change of the loop.
fn dialog_command_within(
    run: &mut qemu::Run,
    command: &str,
    lines: &[&str],
    wait: Duration,
) -> Result<(), String> {
    run.send(command)?;
    for expected in lines {
        if let Some(text) = expected.strip_prefix('=') {
            run.expect_line(expected, |line| line.trim() == text, wait)?;
        } else if let Some(text) = expected.strip_prefix('~') {
            run.expect_line(expected, |line| line.contains(text), wait)?;
        } else {
            run.expect_line(expected, |line| line == *expected, wait)?;
        }
    }
    run.expect("# ", wait)?;
    Ok(())
}

/// The size of the window and the files of /proc `top` reads: the terminal
/// has no size until the host reports its window (the bytes a terminal
/// of the host would send, window.rs); a report sets the size `stty size`
/// shows and gives the foreground group SIGWINCH; `resize` asks the terminal
/// and sets what it answers; `top -b -n 1` lists the shell (asleep, S, while it waits for top), and the files of
/// /proc come in the shapes Linux gives them.
fn window_and_top(run: &mut qemu::Run) -> Result<(), String> {
    // Before the report the size is unknown, and stty says so.
    dialog_command(run, "stty size 2>&1 | grep -c 'standard input'", &["1"])?;
    run.type_raw(&window::report(40, 132))?;
    dialog_command(run, "stty size", &["40 132"])?;
    // A change reaches the foreground group as SIGWINCH: `wait` ends when
    // the trap ran.
    run.send("trap 'echo winch-trapped' WINCH; sleep 30 & wait; echo winch-wait-ended")?;
    std::thread::sleep(Duration::from_secs(1));
    run.type_raw(&window::report(50, 100))?;
    run.expect_line("winch trapped", |l| l == "winch-trapped", DIALOG_STEP)?;
    run.expect_line("winch wait", |l| l == "winch-wait-ended", DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("kill %1; trap - WINCH")?;
    run.expect("# ", DIALOG_STEP)?;
    dialog_command(run, "stty size", &["50 100"])?;
    // stty sets the size too, and a size that did not change signals nothing.
    dialog_command(run, "stty rows 30 cols 90; stty size", &["30 90"])?;
    // The terminal answers resize's question with a position, as a
    // terminal does.
    run.send("resize; echo resize-status $?")?;
    run.expect("\x1b[6n", DIALOG_STEP)?;
    run.type_raw(b"\x1b[24;80R")?;
    run.expect("COLUMNS=80;LINES=24;", DIALOG_STEP)?;
    run.expect_line("resize status", |l| l == "resize-status 0", DIALOG_STEP)?;
    run.expect("# ", DIALOG_STEP)?;
    dialog_command(run, "stty size", &["24 80"])?;
    // top lists the processes: the table has a line of the shell, and the
    // header the memory and the load.
    run.send("top -b -n 1")?;
    run.expect_line("top memory", |l| l.starts_with("Mem: "), DIALOG_STEP)?;
    run.expect_line("top cpu", |l| l.starts_with("CPU: "), DIALOG_STEP)?;
    run.expect_line(
        "top load",
        |l| l.starts_with("Load average: 0.00"),
        DIALOG_STEP,
    )?;
    run.expect_line(
        "top process table",
        |l| l.trim_start().starts_with("PID") && l.contains("COMMAND"),
        DIALOG_STEP,
    )?;
    run.expect_line(
        "the shell in top",
        |l| l.split_whitespace().last() == Some("ash") && l.split_whitespace().nth(3) == Some("S"),
        DIALOG_STEP,
    )?;
    run.expect("# ", DIALOG_STEP)?;
    // The files in the shapes of Linux.
    dialog_command(
        run,
        "head -1 /proc/meminfo | tr -s ' ' | cut -d' ' -f1",
        &["MemTotal:"],
    )?;
    dialog_command(
        run,
        "awk '$1==\"MemTotal:\" {t=$2} $1==\"MemFree:\" {f=$2} END {print (t>0 && f>0 && f<=t) ? \"memory-ok\" : \"memory-bad\"}' /proc/meminfo",
        &["memory-ok"],
    )?;
    dialog_command(run, "head -1 /proc/stat | cut -d' ' -f1", &["cpu"])?;
    dialog_command(run, "awk '/^cpu / {print NF}' /proc/stat", &["11"])?;
    dialog_command(
        run,
        "awk '$1==\"processes\" {print ($2>0)}' /proc/stat",
        &["1"],
    )?;
    dialog_command(run, "awk '{print NF}' /proc/loadavg", &["5"])?;
    dialog_command(run, "awk '{print NF}' /proc/uptime", &["2"])?;
    dialog_command(run, "awk '{print NF}' /proc/$$/statm", &["7"])?;
    dialog_command(run, "awk '{print ($1>0 && $1==$2)}' /proc/$$/statm", &["1"])?;
    dialog_command(run, "grep -c '^Name:.ash$' /proc/$$/status", &["1"])?;
    // The shell waits for awk, so its main thread waits for a reply: S. The
    // state comes from the main thread (process service, ThreadState). A
    // loop of awk that runs all the time is R, a sleeping `sleep` is S, each
    // read from the status of the process while it lives.
    dialog_command(
        run,
        "awk '$1==\"State:\" {print $2, $3}' /proc/$$/status",
        &["S (sleeping)"],
    )?;
    dialog_command(
        run,
        "awk 'BEGIN {for (;;) x++}' & p=$!; sleep 1; awk '$1==\"State:\" {print $2, $3}' /proc/$p/status; kill $p; wait $p 2>/dev/null; echo busy-done",
        &["R (running)", "busy-done"],
    )?;
    dialog_command(
        run,
        "sleep 30 & p=$!; sleep 1; awk '$1==\"State:\" {print $2, $3}' /proc/$p/status; kill $p; wait $p 2>/dev/null; echo idle-done",
        &["S (sleeping)", "idle-done"],
    )?;
    dialog_command(
        run,
        "for f in /proc/[0-9]*; do n=$(awk '$1==\"Name:\" {print $2}' $f/status); c=$(tr '\\0' ' ' < $f/cmdline); echo \"name:$n cmdline:$c\"; done | grep -c -e '^name:? ' -e '^name: ' -e 'cmdline:$'; echo names-done",
        &["0", "names-done"],
    )?;
    dialog_command(
        run,
        "awk '$1==\"VmRSS:\" {print ($2>0)}' /proc/$$/status",
        &["1"],
    )?;
    // The counters only grow: the time of a child that ran, seen while it
    // lived, stays in the sum of the cpu line (and out of the idle time of
    // uptime) once it ended.
    dialog_command_within(
        run,
        "awk 'BEGIN {for (i = 0; i < 1000000; i++) x += i}' & p=$!; sleep 2; a=$(awk '/^cpu / {print $2}' /proc/stat); u=$(cat /proc/uptime); wait $p; b=$(awk '/^cpu / {print $2}' /proc/stat); v=$(cat /proc/uptime); [ $b -ge $a ] && echo cpu-grew; echo \"$u $v\" | awk '{print ($4 >= $2) ? \"idle-grew\" : \"idle-fell\"}'",
        &["cpu-grew", "idle-grew"],
        Duration::from_secs(30),
    )
}

/// The keys of the line editor of the interactive shell, sent as a
/// terminal sends them: each probe ends with the line the shell ran.
fn line_editing(run: &mut qemu::Run) -> Result<(), String> {
    let line =
        |run: &mut qemu::Run, text: &'static str| run.expect_line(text, |l| l == text, DIALOG_STEP);
    // History: Up brings back the last command.
    run.send("echo history-one")?;
    line(run, "history-one")?;
    run.expect("# ", DIALOG_STEP)?;
    run.type_raw(b"\x1b[A\r")?;
    line(run, "history-one")?;
    run.expect("# ", DIALOG_STEP)?;
    // Left, Home, Right, End and Delete move inside the line: b goes
    // between a and c; Z goes after "echo " (Home, five Rights); End, Left
    // and Delete remove the last character.
    run.type_raw(b"echo ac\x1b[Db\r")?;
    line(run, "abc")?;
    run.expect("# ", DIALOG_STEP)?;
    run.type_raw(b"echo xy\x1b[H\x1b[C\x1b[C\x1b[C\x1b[C\x1b[CZ\x1b[F\x1b[D\x1b[3~\r")?;
    line(run, "Zx")?;
    run.expect("# ", DIALOG_STEP)?;
    // Ctrl-A, Ctrl-E, Ctrl-K, Ctrl-U and Ctrl-W.
    run.type_raw(b"two\x01echo \x05 words\r")?;
    line(run, "two words")?;
    run.expect("# ", DIALOG_STEP)?;
    run.type_raw(b"echo drop one\x15echo kept\x01\x0b\x15echo edited\r")?;
    line(run, "edited")?;
    run.expect("# ", DIALOG_STEP)?;
    run.type_raw(b"echo keep drop\x17\r")?;
    line(run, "keep")?;
    run.expect("# ", DIALOG_STEP)?;
    // Tab completes a name; Backspace after it erases from the completed
    // text and leaves no tab in the line.
    run.type_raw(b"ls -1 /bin/mkt\t\r")?;
    line(run, "/bin/mktemp")?;
    run.expect("# ", DIALOG_STEP)?;
    run.type_raw(b"echo /et\t\x7f\x7f\r")?;
    line(run, "/et")?;
    run.expect("# ", DIALOG_STEP)?;
    // Ctrl-C at the prompt drops the line and gives a fresh prompt.
    run.type_raw(b"echo dropped\x03")?;
    run.expect("# ", DIALOG_STEP)?;
    run.send("echo fresh")?;
    line(run, "fresh")?;
    run.expect("# ", DIALOG_STEP)?;
    Ok(())
}

/// `cargo xtask packages`: the check of the descriptions; with `table`, the
/// shell image built and its packages printed with their sizes.
fn packages_command(mode: Option<&str>) -> Result<(), String> {
    packages::check()?;
    match mode {
        None => Ok(()),
        Some("table") => {
            relibc()?;
            busybox_build()?;
            nano_build()?;
            let shell = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
            packages::table("boot-ash-dialog.img", &shell)?;
            // The network packages are in the images with the network.
            net_build()?;
            let net = build_boot_image(net::IMAGE, net::programs(), BOOT_PROFILE)?;
            packages::table(net::IMAGE, &net)
        }
        Some(other) => Err(format!("packages: unknown argument {other}")),
    }
}

fn ash_dialog() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(shell_programs())?;
    clock_probe::date_images_back()?;
    let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
    image_has_notices(&image)?;
    notices::image_has_package_notices(&image, "boot-ash-dialog.img", "busybox")?;
    notices::image_has_package_notices(&image, "boot-ash-dialog.img", "bash")?;
    packages::check()?;
    packages::table("boot-ash-dialog.img", &image)?;
    // What `ls -l` shows of the files of /bin: the mode, the links and the
    // size of the ELF file of the program the file holds (rootfs.rs).
    let elf_size = |program: &str| -> Result<String, String> {
        let elf = private_elf(&image, program);
        let meta = std::fs::metadata(&elf).map_err(|e| format!("{}: {e}", elf.display()))?;
        Ok(meta.len().to_string())
    };
    let busybox = elf_size("busybox-probe")?;
    // BusyBox is one file; ash, sh and the utilities are symbolic links to
    // it (rootfs.rs), each as long as its target name.
    let link = |name: &'static str| ("lrwxrwxrwx", "1".to_string(), name, "7".to_string());
    let bin_listing = [
        link("ash"),
        // Two more links: /libexec/login-probe and /libexec/crypt-probe are names of the same file.
        ("-rwxr-xr-x", "3".to_string(), "busybox", busybox.clone()),
        ("-rwxr-xr-x", "1".to_string(), "bash", elf_size("bash")?),
        link("cat"),
        link("head"),
        ("-rwxr-xr-x", "1".to_string(), "htop", elf_size("htop")?),
        link("ls"),
        link("mktemp"),
        ("-rwxr-xr-x", "1".to_string(), "nano", elf_size("nano")?),
        link("nc"),
        ("-rwxr-xr-x", "1".to_string(), "ncdu", elf_size("ncdu")?),
        link("sh"),
        link("sleep"),
        link("timeout"),
        link("wc"),
    ];
    // The entries of /bin: the table of the image lists them (rootfs.rs).
    let bin_count = rootfs::bin_entries().to_string();
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect(SERVICES_STARTED, BOOT_TIMEOUT)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo interactive-ready")?;
        run.expect("echo interactive-ready", DIALOG_STEP)?;
        run.expect_line(
            "interactive-ready",
            |line| line == "interactive-ready",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Each builtin produces an observed result. The numeric false cases
        // also check exit status, and command bypasses the function named echo.
        let builtin_cases: &[(&str, &[&str])] = &[
            ("echo arithmetic:$((6 * 7))", &["arithmetic:42"]),
            (
                "test 7 -eq 7; echo test-true:$?; test 7 -eq 8; echo test-false:$?",
                &["test-true:0", "test-false:1"],
            ),
            (
                "[ word = word ]; echo bracket-true:$?; [ word = other ]; echo bracket-false:$?",
                &["bracket-true:0", "bracket-false:1"],
            ),
            (
                "printf 'formatted:%04d:%s\\n' 7 word",
                &["formatted:0007:word"],
            ),
            (
                "set -- -a -b value; while getopts 'ab:' opt; do echo option:$opt:$OPTARG; done; echo option-index:$OPTIND",
                &["option:a:", "option:b:value", "option-index:4"],
            ),
            ("alias hello='echo alias-ready'", &[]),
            ("hello", &["alias-ready"]),
            (
                "unalias hello; command -v hello >/dev/null; echo unalias:$?",
                &["unalias:127"],
            ),
            (
                "echo() { printf 'function:%s\\n' \"$1\"; }; echo called; command echo bypassed; unset -f echo",
                &["function:called", "bypassed"],
            ),
            ("command -v printf", &["printf"]),
            // The time zones come from the TZif files of /usr/share/zoneinfo
            // (UTC needs no file) and from POSIX rules in TZ; 2200000000 is
            // after the last transition of the files, which the rule in their
            // footer gives.
            (
                "for z in UTC Europe/Berlin Asia/Kolkata Australia/Sydney; do TZ=$z date -d @1700000000 '+%Y-%m-%d %H:%M:%S %Z'; done",
                &[
                    "2023-11-14 22:13:20 UTC",
                    "2023-11-14 23:13:20 CET",
                    "2023-11-15 03:43:20 IST",
                    "2023-11-15 09:13:20 AEDT",
                ],
            ),
            (
                "TZ=Europe/Berlin date -d @1720000000 '+%H:%M:%S %Z'; TZ=Australia/Sydney date -d @1720000000 '+%H:%M:%S %Z'; TZ=America/Los_Angeles date -d @1720000000 '+%H:%M:%S %Z %z'",
                &["11:46:40 CEST", "19:46:40 AEST", "02:46:40 PDT -0700"],
            ),
            (
                "TZ=Europe/Berlin date -d @2200000000 '+%Y-%m-%d %H:%M:%S %Z'; TZ=America/New_York date -d @2200000000 '+%H:%M:%S %Z'",
                &["2039-09-19 01:06:40 CEST", "19:06:40 EDT"],
            ),
            (
                "TZ=EST5EDT date -d @1720000000 '+%H:%M:%S %Z'; TZ=XYZ-3 date -d @1720000000 '+%H:%M:%S %Z'; TZ=Nowhere/Land date -d @1720000000 '+%H:%M:%S %Z'",
                &["05:46:40 EDT", "12:46:40 XYZ", "09:46:40 UTC"],
            ),
        ];
        for (command, expected) in builtin_cases {
            run.send(command)?;
            for expected_line in *expected {
                run.expect_line(expected_line, |line| line == *expected_line, DIALOG_STEP)?;
            }
            run.expect("# ", DIALOG_STEP)?;
        }
        // The line editor of the shell erases the "x" on screen (backspace
        // and clear to the end of the line) and ash gets "echo abc".
        run.send("echo abx\x7fc")?;
        run.expect("echo abx\x08\x1b[Jc", DIALOG_STEP)?;
        run.expect_line("abc", |line| line == "abc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        line_editing(&mut run)?;
        // The name of the terminal is the layer's to resolve (5f): the
        // shell opens /dev/console for a redirection, and a file of /bin
        // that the shell forks and execs writes to the descriptor it
        // inherits (the terminal moves through exec).
        run.send("echo console >/dev/console")?;
        run.expect("echo console >/dev/console", DIALOG_STEP)?;
        run.expect_line("console", |line| line == "console", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls -1 /etc >/dev/console")?;
        run.expect("/bin/ls -1 /etc >/dev/console", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The first goal of 5f: INTR at the console reaches the shell's
        // foreground group, the shell's session's (its getty made it): the
        // command ends by SIGINT and the shell, which catches it, goes on.
        run.send("echo sleeping; sleep 100")?;
        run.expect_line("sleeping", |line| line == "sleeping", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_secs(2));
        run.type_raw(b"\x03")?;
        run.expect("^C", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect_line("130", |line| line == "130", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo stopping; sleep 100")?;
        run.expect_line("stopping", |line| line == "stopping", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_secs(1));
        run.type_raw(b"\x1a")?;
        run.expect("^Z", DIALOG_STEP)?;
        run.expect("Stopped", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("jobs")?;
        run.expect("Stopped", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("bg")?;
        run.expect("sleep 100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("fg")?;
        run.expect("sleep 100", DIALOG_STEP)?;
        std::thread::sleep(Duration::from_millis(500));
        run.type_raw(b"\x03")?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect_line("130", |line| line == "130", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -1 /")?;
        run.expect("ls -1 /", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -1 /etc")?;
        run.expect("ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -la")?;
        run.expect("ls -la", DIALOG_STEP)?;
        // The directories show as such: st_mode of a directory.
        run.expect("dr-xr-xr-x", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The time of the host in `date`, the time of the build on the files.
        clock_probe::check(&mut run, &image)?;
        // The files of the boot image's table: the modes and the sizes of
        // the ELF files, the links to BusyBox with their targets, one
        // command each.
        for (mode, links, name, size) in &bin_listing {
            let command = format!("ls -l /bin/{name}");
            run.send(&command)?;
            run.expect(&command, DIALOG_STEP)?;
            let tail = if mode.starts_with('l') {
                format!("/bin/{name} -> busybox")
            } else {
                format!("/bin/{name}")
            };
            run.expect_line(
                name,
                |line| {
                    let words: Vec<_> = line.split_whitespace().collect();
                    line.starts_with(mode)
                        && words.get(1).copied() == Some(links.as_str())
                        && words.contains(&size.as_str())
                        && line.ends_with(&tail)
                },
                DIALOG_STEP,
            )?;
            run.expect("# ", DIALOG_STEP)?;
        }
        // The service and the test program are in /libexec, set-user-ID
        // service of another owner among them.
        let service = "ls -l /libexec/ramfs";
        run.send(service)?;
        run.expect(service, DIALOG_STEP)?;
        let ramfs_size = elf_size("ramfs")?;
        run.expect_line(
            "/libexec/ramfs",
            |line| {
                line.starts_with("-rwsr-x---")
                    && line.split_whitespace().any(|word| word == ramfs_size)
                    && line.ends_with("/libexec/ramfs")
            },
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls --help")?;
        run.expect("ls --help", DIALOG_STEP)?;
        run.expect("Usage: ls", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("le /?")?;
        run.expect("le /?", DIALOG_STEP)?;
        run.expect("ash: le: not found", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A command with a path is no applet: ash forks for it (5d) and
        // the child execs the file. A file that is missing ends the child
        // with 127 and the shell goes on.
        run.send("/bin/x")?;
        run.expect("/bin/x", DIALOG_STEP)?;
        run.expect("ash: /bin/x: not found", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("127", |line| line == "127", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // External programs: fork and exec of a file of /bin, alone, in a
        // list and with a status.
        run.send("/bin/ls -la")?;
        run.expect("/bin/ls -la", DIALOG_STEP)?;
        run.expect("dr-xr-xr-x", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls -1 /etc")?;
        run.expect("/bin/ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hi && ls -1 /etc")?;
        run.expect("echo hi && ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("hi", |line| line == "hi", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hi && /bin/ls -1 /etc")?;
        run.expect("echo hi && /bin/ls -1 /etc", DIALOG_STEP)?;
        run.expect_line("hi", |line| line == "hi", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ash -c 'exit 3'")?;
        run.expect("/bin/ash -c 'exit 3'", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("3", |line| line == "3", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ash -c '/bin/ash -c \"exit 4\"; echo inner $?'")?;
        run.expect_line("inner 4", |line| line == "inner 4", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /missing")?;
        run.expect("ls /missing", DIALOG_STEP)?;
        run.expect("No such file or directory", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo $?")?;
        run.expect("echo $?", DIALOG_STEP)?;
        run.expect_line("1", |line| line == "1", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo after-ls")?;
        run.expect("echo after-ls", DIALOG_STEP)?;
        run.expect_line("after-ls", |line| line == "after-ls", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd etc")?;
        run.expect("cd etc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("pwd")?;
        run.expect("pwd", DIALOG_STEP)?;
        run.expect_line("/etc", |line| line == "/etc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls -la")?;
        run.expect("ls -la", DIALOG_STEP)?;
        run.expect("motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd ..")?;
        run.expect("cd ..", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls tmp")?;
        run.expect("ls tmp", DIALOG_STEP)?;
        run.expect("probe", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /etc")?;
        run.expect("ls /etc", DIALOG_STEP)?;
        run.expect("motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cd /missing")?;
        run.expect("cd /missing", DIALOG_STEP)?;
        run.expect("No such file or directory", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo after-cd-error")?;
        run.expect("echo after-cd-error", DIALOG_STEP)?;
        run.expect_line(
            "after-cd-error",
            |line| line == "after-cd-error",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Pipelines (5e): each side a child of the shell, the ends of the
        // pipe service's pipes as its standard streams.
        run.send("ls /etc | cat")?;
        run.expect("ls /etc | cat", DIALOG_STEP)?;
        run.expect_line("motd", |line| line == "motd", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo hello | cat | cat")?;
        run.expect("echo hello | cat | cat", DIALOG_STEP)?;
        run.expect_line("hello", |line| line == "hello", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The shell of `system` and `popen` is in the image: /bin/sh runs a
        // command of its own and reads one from a pipe.
        run.send("/bin/sh -c 'echo shell-ran $0 $((6*7))'")?;
        run.expect_line("sh ran", |line| line == "shell-ran ash 42", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo 'echo piped-sh' | /bin/sh")?;
        run.expect_line("sh from a pipe", |line| line == "piped-sh", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("ls /bin | wc -l")?;
        run.expect("ls /bin | wc -l", DIALOG_STEP)?;
        run.expect_line(
            "the count of /bin",
            |line| line.trim() == bin_count,
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // The utilities of XCU: each of the 112 answers `command -v`,
        // 28 names a line.
        for names in XCU_UTILITIES.chunks(28) {
            let command = format!(
                "n=0; for u in {}; do command -v $u >/dev/null && n=$((n+1)); done; echo found:$n",
                names.join(" ")
            );
            run.send(&command)?;
            let missing = names.iter().filter(|n| XCU_MISSING.contains(n)).count();
            let expected = format!("found:{}", names.len() - missing);
            run.expect_line(&expected, |line| line == expected, DIALOG_STEP)?;
            run.expect("# ", DIALOG_STEP)?;
        }
        // What the utilities do.
        for (command, lines) in UTILITY_DIALOG {
            dialog_command(&mut run, command, lines)?;
        }
        // ps: the process service lists a background sleep with its
        // parent, the shell, and no longer once it is gone.
        run.send("/bin/sleep 100 & echo pids:$$:$!")?;
        let pids = run.expect_line("pids", |line| line.starts_with("pids:"), DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        let mut pids = pids.trim().split(':').skip(1);
        let (shell, child) = (
            pids.next().ok_or("no shell pid")?.to_string(),
            pids.next().ok_or("no child pid")?.to_string(),
        );
        // The child execs the program a moment after the fork.
        dialog_command(&mut run, "sleep 2", &[])?;
        run.send("ps -o pid,ppid,comm")?;
        run.expect_line(
            "the header of ps",
            |line| line.split_whitespace().collect::<Vec<_>>() == ["PID", "PPID", "COMMAND"],
            DIALOG_STEP,
        )?;
        run.expect_line(
            "sleep in ps",
            |line| {
                line.split_whitespace().collect::<Vec<_>>()
                    == [child.as_str(), shell.as_str(), "sleep"]
            },
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        dialog_command(&mut run, "ps -o comm | grep -c '^sleep$'", &["=1"])?;
        dialog_command(&mut run, "ps | head -1", &["~PID"])?;
        dialog_command(
            &mut run,
            "ps -o pid,stat | awk -v p=$! '$1==p {print $2}'",
            // A sleeping process runs no ticks: its state is S.
            &["S"],
        )?;
        dialog_command(
            &mut run,
            "kill $!; wait $!; ps -o pid | awk -v p=$! '$1==p' | wc -l",
            &["=0"],
        )?;
        // nice sets the nice value, which `ps` shows (/proc/<pid>/stat).
        dialog_command(
            &mut run,
            "nice -n 5 /bin/sleep 100 & sleep 1; ps -o pid,nice | awk -v p=$! '$1==p {print $2}'; kill $!; wait $!",
            &["=5"],
        )?;
        // The directory of /proc with a slash lists as without, and the
        // directory of a process lists its three files.
        dialog_command(&mut run, "ls -1 /proc/ | grep -cx uptime", &["=1"])?;
        dialog_command(
            &mut run,
            "ls -1 /proc/$$ | sort | tr '\\n' ' '; echo",
            &["~cmdline stat statm status task"],
        )?;
        // The threads of a process: its main thread is the one entry of
        // task, whose number is the PID, and its status counts it.
        dialog_command(
            &mut run,
            "ls -1 /proc/$$/task | grep -cx $$; awk '$1==\"Threads:\" {print $2}' /proc/$$/status; awk '{print $1}' /proc/$$/task/$$/stat | grep -cx $$",
            &["1", "1", "1"],
        )?;
        dialog_command(
            &mut run,
            "ls /proc/999999; echo missing $?",
            &["~missing 1"],
        )?;
        // Behind the names are the applets: of the 112 names, ten are
        // builtins of the shell and `sh` is the shell's second name, and the
        // other 101 are applets BusyBox lists, less the ones it lacks.
        run.send("busybox --list >/tmp/applets; : >/tmp/want")?;
        run.expect("# ", DIALOG_STEP)?;
        for names in XCU_UTILITIES.chunks(28) {
            run.send(&format!("printf '%s\\n' {} >>/tmp/want", names.join(" ")))?;
            run.expect("# ", DIALOG_STEP)?;
        }
        run.send("grep -cxF -f /tmp/want /tmp/applets")?;
        let applets = (101 - XCU_MISSING.len()).to_string();
        run.expect_line("applets", |line| line == applets, DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // Time and sockets: sleep and timeout, and nc over the
        // loopback of the socket service, a server in the background and a
        // client that sends it a line.
        run.send("sleep 1; echo slept $?")?;
        run.expect_line("slept 0", |line| line == "slept 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("timeout 5 /bin/ls /bin/nc; echo in-time-status $?")?;
        run.expect_line("in-time", |line| line == "/bin/nc", DIALOG_STEP)?;
        run.expect_line(
            "in-time-status 0",
            |line| line == "in-time-status 0",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("timeout 1 /bin/sleep 30; echo cut-short $?")?;
        run.expect_line("cut-short 143", |line| line == "cut-short 143", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("nc -l -p 4040 > /tmp/nc.out & sleep 1; echo hello-nc | nc 127.0.0.1 4040; wait; cat /tmp/nc.out")?;
        run.expect_line("nc line", |line| line == "hello-nc", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A writer that writes nothing and outlasts its reader's start: the
        // reader sits in `read` on the empty pipe when the last end of the
        // writer closes, and that end wakes it.
        run.send("(/bin/ls /bin > /dev/null) | cat; echo piped $?")?;
        run.expect_line("piped 0", |line| line == "piped 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("/bin/ls /nope | /bin/cat; echo status $?")?;
        run.expect_line("status 0", |line| line == "status 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // A job in the background reads /dev/null; `wait` returns when it
        // ends and gives its status.
        run.send("/bin/ls -1 /etc & wait")?;
        run.expect("/bin/ls -1 /etc & wait", DIALOG_STEP)?;
        let mut accounts = vec!["motd", "passwd", "group", "shadow"];
        while !accounts.is_empty() {
            let name = run.expect_line(
                "a remaining /etc account file",
                |line| accounts.contains(&line),
                DIALOG_STEP,
            )?;
            accounts.retain(|account| *account != name);
        }
        run.expect("# ", DIALOG_STEP)?;
        run.send("echo job-ended & wait; echo wait $?")?;
        run.expect_line("job-ended", |line| line == "job-ended", DIALOG_STEP)?;
        run.expect_line("wait 0", |line| line == "wait 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // Whatever a command writes to /dev/null is gone, and its input
        // from there is at the end.
        run.send("echo lost > /dev/null && echo gone; echo more >> /dev/null && echo gone-too")?;
        run.expect_line("gone", |line| line == "gone", DIALOG_STEP)?;
        run.expect_line("gone-too", |line| line == "gone-too", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("cat < /dev/null; echo null $?")?;
        run.expect_line("null 0", |line| line == "null 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The random devices (5e'): character devices by `ls -l`, read
        // through pipelines by the children of the shell (the layer of
        // each serves the bytes from its own generator), a write taken.
        for name in ["null", "random", "urandom"] {
            let command = format!("ls -l /dev/{name}");
            run.send(&command)?;
            run.expect(&command, DIALOG_STEP)?;
            run.expect_line(
                name,
                |line| {
                    line.starts_with("crw-rw-rw-")
                        && line.split_whitespace().last() == Some(format!("/dev/{name}").as_str())
                },
                DIALOG_STEP,
            )?;
            run.expect("# ", DIALOG_STEP)?;
        }
        run.send("head -c 4096 /dev/urandom | wc -c")?;
        run.expect("head -c 4096 /dev/urandom | wc -c", DIALOG_STEP)?;
        run.expect_line("4096 bytes", |line| line.trim() == "4096", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("head -c 100 /dev/random | wc -c")?;
        run.expect("head -c 100 /dev/random | wc -c", DIALOG_STEP)?;
        run.expect_line("100 bytes", |line| line.trim() == "100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The writer never ends: the reader's exit closes the pipe.
        run.send("cat /dev/urandom | head -c 100 | wc -c")?;
        run.expect("cat /dev/urandom | head -c 100 | wc -c", DIALOG_STEP)?;
        run.expect_line("100 bytes by cat", |line| line.trim() == "100", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // The lines of #1234: a writer with large writes whose reader ends is ended by SIGPIPE
        // (status 141) and says nothing.
        dialog_command(
            &mut run,
            "(dd if=/dev/zero bs=4096 count=1000; echo dd:$? >&2) | head -c 1000 >/dev/null",
            &["=dd:141"],
        )?;
        dialog_command(
            &mut run,
            "(cat /dev/zero; echo cat:$? >&2) | head -c 65536 >/dev/null",
            &["=cat:141"],
        )?;
        run.send("echo lost > /dev/urandom && echo taken")?;
        run.expect_line("taken", |line| line == "taken", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // ash's $RANDOM is a generator of the shell (seeded with the
        // process number and the time); a seed given repeats it.
        run.send(
            "a=$RANDOM; b=$RANDOM; case $a in $b) echo same-random;; *) echo differ-random;; esac",
        )?;
        run.expect_line("differ-random", |line| line == "differ-random", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send("RANDOM=7; a=$RANDOM; RANDOM=7; b=$RANDOM; case $a in $b) echo repeats;; *) echo no-repeat;; esac")?;
        run.expect_line("repeats", |line| line == "repeats", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        // mktemp creates an exclusive file with a name from the generator.
        run.send("mktemp /tmp/dialog.XXXXXX; echo mktemp $?")?;
        let temporary = run.expect_line(
            "temporary file name",
            |line| {
                line.strip_prefix("/tmp/dialog.").is_some_and(|suffix| {
                    suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
                })
            },
            DIALOG_STEP,
        )?;
        run.expect_line("mktemp 0", |line| line == "mktemp 0", DIALOG_STEP)?;
        run.expect("# ", DIALOG_STEP)?;
        run.send(&format!("/bin/ls {temporary}; echo temporary-file $?"))?;
        run.expect_line(
            "created temporary file",
            |line| line == temporary,
            DIALOG_STEP,
        )?;
        run.expect_line(
            "temporary-file 0",
            |line| line == "temporary-file 0",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        // Every search through PATH tries each directory in turn, and the
        // images of the failed attempts go back to the pool of the process
        // service: 40 searches with three misses each end as the first did.
        run.send("saved=$PATH; PATH=/miss1:/miss2:/miss3:$saved; i=0; while [ $i -lt 40 ]; do uname > /dev/null || break; i=$((i+1)); done; PATH=$saved; echo path-misses $i")?;
        run.expect_line(
            "path-misses 40",
            |line| line == "path-misses 40",
            DIALOG_STEP,
        )?;
        run.expect("# ", DIALOG_STEP)?;
        window_and_top(&mut run)?;
        // Ctrl-D on an empty line ends the shell.
        run.type_raw(b"\x04")?;
        run.expect(
            "init: busybox-probe ended: exit code 0, not restarted",
            DIALOG_STEP,
        )
    })();
    let output = run.stop();
    symbolize::backtrace(&output.lines, &kernel.elf);
    talked?;
    if output.lines.iter().any(|line| {
        line.contains("process fault:")
            || line.contains("KERNEL PANIC")
            || line.contains("out of memory")
            || line.contains("I/O error")
    }) {
        return Err("ash dialog faulted".into());
    }
    if !["etc", "tmp"]
        .iter()
        .all(|entry| output.lines.iter().any(|line| line == entry))
    {
        return Err("ash root listing is incomplete".into());
    }
    if !["etc", "tmp"].iter().all(|entry| {
        output
            .lines
            .iter()
            .any(|line| line.starts_with('d') && line.ends_with(entry))
    }) {
        return Err("ash long listing is incomplete".into());
    }
    let elf = private_elf(&image, "busybox-probe");
    // Information only: a program's size has no bound, the kernel's has.
    let text = text_size(&elf)?;
    println!("BusyBox ash interactive guest dialog passed; .text {text} bytes");
    Ok(())
}

/// The kinds of the lines of the terminal service (tag 5), by the
/// numbers of proto_tty::Method.
const TTY_STEP_KINDS: [(usize, &str); 18] = [
    (1, "ReadStart"),
    (2, "ReadTake"),
    (3, "ReadCancel"),
    (4, "WriteStart"),
    (5, "WriteTake"),
    (6, "WriteCancel"),
    (7, "Clone"),
    (8, "GetAttr"),
    (9, "SetAttr"),
    (10, "Abandon"),
    (11, "DrainStart"),
    (12, "DrainTake"),
    (13, "DrainCancel"),
    (14, "FlushQueues"),
    (15, "Flow"),
    (64, "heartbeat: its own part, the send to init is the wait"),
    (
        65,
        "own step: input, room, the next step, the timer of VTIME",
    ),
    (66, "session gone"),
];

/// The probe of the terminal service (tests/tty) on QEMU, or over the
/// Virtio console on Apple VZ (`vz`): xtask types INTR after "lost", then
/// "ab", DEL, "c" and Enter, and the probe's canonical read gives "ac\n"
/// while the console shows the echo of the erase; with VMIN 1 each byte
/// typed comes alone; 200 lines of output come whole and in order. On QEMU
/// the measure of the steps follows (`tty_steps`).
const ENDED_TTY: &str = "init: tty-probe ended: exit code 0, not restarted";

/// The echo `^C` of the INTR the probe typed and the terminal's kernel log line `tty: SIGINT, no
/// foreground process group`, in either order. The terminal writes the log line first and the echo
/// after it; the console driver merges the two sources at a line start, and which comes out first
/// depends on whether the driver took the log record before it served the echo's WRITE. With the
/// driver above every other level that was always the echo; the driver at 32 after its budget is
/// spent can be preempted in the middle of a step by the terminal and takes the record first.
fn expect_interrupt_echo(run: &mut qemu::Run) -> Result<(), String> {
    run.expect_seen("tty: SIGINT, no foreground process group", DIALOG_STEP)?;
    run.expect("^C", DIALOG_STEP)
}

fn tty_probe(vz: bool) -> Result<(), String> {
    let image = if vz {
        build_boot_image("boot-tty-vz.img", &TTY_VZ_PROGRAMS, BOOT_PROFILE)?
    } else {
        build_boot_image("boot-tty.img", &TTY_PROGRAMS, BOOT_PROFILE)?
    };
    let (cmd, _) = probe_command(&image, vz)?;
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        run.expect("tty-probe: canonical read waits", BOOT_TIMEOUT)?;
        // INTR drops what was typed before it and asks for SIGINT.
        run.type_raw(b"lost\x03")?;
        expect_interrupt_echo(&mut run)?;
        run.send("ab\x7fc")?;
        // The echo: the erase of the "b" and Enter as CR LF.
        run.expect("ab\x08 \x08c\r\n", DIALOG_STEP)?;
        run.expect("tty-probe: read ac and a newline", DIALOG_STEP)?;
        for (i, b) in ["x", "y", "z"].iter().enumerate() {
            run.expect(&format!("tty-probe: raw read {i} waits"), DIALOG_STEP)?;
            run.type_raw(b.as_bytes())?;
            run.expect(&format!("tty-probe: raw read {i} gave {b}"), DIALOG_STEP)?;
        }
        run.expect("tty-probe: raw reads gave each byte", DIALOG_STEP)?;
        // The report of the host's window, then a byte for the read to give.
        run.expect("tty-probe: window report waits", DIALOG_STEP)?;
        run.type_raw(&window::report(40, 132))?;
        run.type_raw(b"w")?;
        run.expect("tty-probe: window report set 40 by 132", DIALOG_STEP)?;
        // One Ctrl-] alone, with nothing after it.
        run.expect("tty-probe: lone GS waits", DIALOG_STEP)?;
        run.type_raw(b"\x1d")?;
        run.expect("tty-probe: lone GS came", DIALOG_STEP)?;
        // ONLCR clear: the console's driver adds no CR either.
        run.expect_bytes(b"\nbare-lf\n", DIALOG_STEP)?;
        run.expect("tty-probe: wrote", DIALOG_STEP)?;
        run.expect("tty-probe: ok", DIALOG_STEP)?;
        // Init's end line goes straight to the console and the probe's last lines
        // through the terminal service, so the two come in no fixed order.
        run.expect_seen(ENDED_TTY, DIALOG_STEP)?;
        // The debug completion can precede bytes already accepted by UART.
        run.expect_seen(
            "tty-probe line 199 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            DIALOG_STEP,
        )
    })();
    let output = run.stop();
    if vz {
        vz::stop_hint(result)?;
    } else {
        result?;
    }
    // The lines of the output come whole, each once, in their order. A
    // line of the kernel's log may cut one short: the driver shows the
    // part that went out again after it (uart::output), so a part of a
    // line comes before the line whole.
    let text = " abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let want: Vec<String> = (0..200)
        .map(|n| format!("tty-probe line {n:03}{text}"))
        .collect();
    let mut next = 0;
    for line in output
        .lines
        .iter()
        .filter(|l| l.starts_with("tty-probe line "))
    {
        let Some(wanted) = want.get(next) else {
            return Err(format!("a line past the probe's {}: {line:?}", want.len()));
        };
        if line == wanted {
            next += 1;
        } else if !wanted.starts_with(line.as_str()) {
            return Err(format!("line {next} of the probe came as {line:?}"));
        }
    }
    if next != want.len() {
        return Err(format!("{next} lines of the probe's {} came", want.len()));
    }
    println!(
        "terminal service guest probe passed on {}",
        if vz { "the Virtio console" } else { "the UART" }
    );
    if vz { Ok(()) } else { tty_steps() }
}

/// The measure of the terminal service's steps under -icount, against a
/// quiet driver (tests/tty, roles `S` and `s`): every step stays under
/// term B (a chunk of input through the discipline with the longest echo,
/// a message of output to the driver, WAITERS notifications), and every
/// byte of echo and output reached the driver.
fn tty_steps() -> Result<(), String> {
    let image = build_boot_image("boot-tty-steps.img", &TTY_STEPS_PROGRAMS, BOOT_PROFILE)?;
    let (mut cmd, kernel) = probe_command(&image, false)?;
    cmd.args(qemu::ICOUNT);
    let output = run_until_all(
        cmd,
        BOOT_TIMEOUT,
        &["init: tty-probe ended", "tty-probe: ok"],
        &kernel.elf,
    )?;
    let dir = target_dir().join("measure");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let log = dir.join("tty-steps.log");
    std::fs::write(&log, output.lines.join("\n") + "\n")
        .map_err(|e| format!("{}: {e}", log.display()))?;
    qemu::expect_stopped_on(&output, ENDED_TTY)?;
    qemu::expect_marker(&output, "tty-probe: ok")?;
    // 255 clones of one root alive, each asked, then ended: the steps of
    // Clone, GetAttr and a session's end below run with the tables full.
    qemu::expect_marker(&output, "tty-probe: holdsets 255 clones live")?;
    let steps = longest_steps(&output.lines, "5");
    step_line::within_b(&output.lines, "5", step_line::Kinds::All)?;
    let waits = longest_waits(&output.lines, "5");
    let mut table = String::from("kind method ticks(own) detail wait\n");
    for (kind, ticks, detail) in &steps {
        let name = TTY_STEP_KINDS
            .iter()
            .find(|(k, _)| k == kind)
            .map_or("other", |(_, n)| n);
        let wait = wait_of(&waits, *kind);
        table += &format!("tty {kind} {name} {ticks} {detail} {wait}\n");
    }
    let path = dir.join("tty-steps.txt");
    std::fs::write(&path, &table).map_err(|e| format!("{}: {e}", path.display()))?;
    print!("terminal service steps under icount:\n{table}");
    // Each method and the service's own notifications made a step, each
    // under term B in its own part; the waits have their own bound.
    for kind in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 65, 66] {
        let ticks = steps.iter().find(|(k, ..)| *k == kind).map_or(0, |r| r.1);
        if ticks == 0 || ticks > RAM_STEP_MAX {
            return Err(format!(
                "the terminal service: kind {kind} took {ticks} ticks, past {RAM_STEP_MAX} or none: {steps:?}"
            ));
        }
    }
    if let Some(row) = steps.iter().find(|r| r.1 > RAM_STEP_MAX) {
        return Err(format!("the terminal service: a step past term B: {row:?}"));
    }
    check_waits(&output.lines, &["5"], "the terminal service")?;
    if wait_of(&waits, 64) == 0 {
        return Err(format!(
            "the terminal service: no wait of the heartbeat counted: {waits:?}"
        ));
    }
    println!("terminal service steps passed: {}", log.display());
    Ok(())
}

fn ash_shell() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(shell_programs())?;
    let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
    let cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    // The end of the shell ends the machine, and the command returns the
    // shell's status to the terminal of the host. The keys go to the machine
    // through a pipe with the size of the host's window (window.rs).
    let terminal = window::RawTerminal::enter();
    let ended = interactive_qemu(
        cmd,
        &kernel.elf,
        Stdio::piped(),
        Some(window::feeder()),
        true,
        None,
    );
    drop(terminal);
    match ended? {
        Some(code) if code != 0 => exit(code),
        _ => Ok(()),
    }
}

/// The probe of the end of the interactive shell: `exit 3` typed at its
/// prompt ends the machine and the run gives 3.
fn ash_shell_exit() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    nano_build()?;
    bash_build()?;
    let kernel = probe_kernel(shell_programs())?;
    let image = build_boot_image("boot-ash-dialog.img", shell_programs(), BOOT_PROFILE)?;
    let cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    let feed = Box::new(
        |mut pipe: std::process::ChildStdin, prompt: &std::sync::atomic::AtomicBool| {
            use std::io::Write;
            let began = std::time::Instant::now();
            while !prompt.load(std::sync::atomic::Ordering::SeqCst) {
                if began.elapsed() > BOOT_TIMEOUT {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = pipe.write_all(b"exit 3\r").and_then(|()| pipe.flush());
            // Keep the pipe open: the machine ends by the shell's end.
            std::thread::sleep(Duration::from_secs(600));
        },
    );
    let limit = Some(BOOT_TIMEOUT + DIALOG_STEP * 4);
    match interactive_qemu(cmd, &kernel.elf, Stdio::piped(), Some(feed), true, limit)? {
        Some(3) => {
            println!("BusyBox ash shell end probe passed: exit 3 ended the machine");
            Ok(())
        }
        other => Err(format!(
            "the shell's status was {other:?}, expected Some(3)"
        )),
    }
}

fn os_test_headers(args: &[String]) -> Result<(), String> {
    relibc()?;
    run_cmd(&mut build_script(root().join("tools/build-os-test.py")))?;
    let work = target_dir().join("os-test-headers");
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let object = work.join("empty-main.o");
    let script = root().join("tools/check-os-test-headers.py");
    run_cmd(
        Command::new("python3")
            .arg(&script)
            .arg("--bootstrap")
            .arg(&object),
    )?;
    let plan = work.join("link-plan");
    ostest::export_link_plan(&plan, &object.display().to_string())?;
    run_cmd(
        Command::new("python3")
            .arg(&script)
            .arg("--link-plan")
            .arg(plan)
            .args(args),
    )?;
    // A whole run is checked against the tests that were good before.
    if args.is_empty() {
        let table = target_dir().join("measure/os-test-headers.tsv");
        let text =
            std::fs::read_to_string(&table).map_err(|e| format!("{}: {e}", table.display()))?;
        guards::check(
            "os-test headers",
            "Tests of os-test include and namespace with outcome good in cargo xtask os-test-headers; STAFETO_BLESS=1 cargo xtask os-test-headers rewrites it",
            &guards::headers_passed(&text),
            &root().join("tests/os-test/headers-pass.txt"),
        )?;
    }
    Ok(())
}

fn ls_probe() -> Result<(), String> {
    relibc()?;
    busybox_build()?;
    let kernel = probe_kernel(&LS_PROGRAMS)?;
    let image = build_boot_image("boot-ls.img", &LS_PROGRAMS, BOOT_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    const ENDED: &str = "init: busybox-probe ended: exit code 0, not restarted";
    let output = run_until(cmd, BOOT_TIMEOUT, Some(ENDED), &kernel.elf)?;
    qemu::expect_stopped_on(&output, ENDED)?;
    for entry in ["etc", "tmp", "motd"] {
        qemu::expect_line(&output, entry)?;
    }
    println!("BusyBox ls guest probe passed");
    Ok(())
}

/// `cargo xtask test`: the host tests, then the boots, up to `jobs` at a
/// time (jobs.rs). The boots stand alone, so the order of the list is the
/// order of the output and of the files of measures, and `--jobs 1` runs
/// them one after the other in it. Under -icount the numbers of the
/// kernel tests count instructions, so a loaded host changes none of
/// them.
fn test(jobs: usize) -> Result<(), String> {
    host_tests()?;
    if jobs > 1 {
        // What several boots share is built once, before they start, so
        // that the log tells where each line comes from.
        relibc()?;
        busybox_build()?;
        for variant in [
            Variant::Normal,
            Variant::KeepPieces,
            Variant::Test,
            Variant::TestEl0,
            Variant::TestIcount,
            Variant::TestIcountEl0,
        ] {
            build(variant)?;
        }
        build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
        build_boot_image("boot-svc.img", &SVC_PROGRAMS, TEST_PROFILE)?;
    }
    let (os_test, plan) = ostest::plan()?;
    jobs::run_all(boot_jobs(os_test), jobs)?;
    // Checks that read the host's time on TCG run alone, after the rest.
    jobs::run_all(timing_jobs(), 1)?;
    println!("Rust POSIX C ABI, errno and shared-file guest probes passed");
    ostest::finish(plan)?;
    write_measures()?;
    println!("all checks passed");
    Ok(())
}

/// The boots of `test` that need controlled host load: wall-clock checks
/// and process measurements with external virtio interrupts run one at a time
/// after the independent functional boots.
fn timing_jobs() -> Vec<jobs::Job> {
    use jobs::job;
    vec![
        // External virtio interrupts shift heartbeat release phase under
        // concurrent TCG load. Preserve both measured crowds without competing
        // QEMU instances; the service budgets and wait limits stay unchanged.
        job("process-steps 4", || {
            process_steps(&qemu::VIRT_2G, 4, false)
        }),
        job("process-steps 7", || {
            process_steps(&qemu::VIRT_2G, 7, false)
        }),
        // The heartbeats of the services on one grid: the worst phase of
        // their wait for init (the GetLimit client's wait has no limit in it).
        job("process-steps grid", || {
            process_steps(&qemu::VIRT_2G, 7, true)
        }),
        // A hung test is killed after a second of the host's time.
        ostest::runner_check_job(),
        job(
            "elf boot without a device tree",
            elf_boot_reports_missing_device_tree,
        ),
        job("init tests 512M", || {
            init_tests(&qemu::VIRT, false).map(drop)
        }),
        job("init tests 2G", || {
            init_tests(&qemu::VIRT_2G, false).map(drop)
        }),
        job("init tests GICv3", || {
            init_tests(&qemu::VIRT_V3, false).map(drop)
        }),
        job("init tests EL2", || {
            init_tests(&qemu::VIRT_EL2, false).map(drop)
        }),
    ]
}

/// The independent boots of `test`, in the order they ran in before there
/// were jobs.
fn boot_jobs(os_test: Vec<jobs::Job>) -> Vec<jobs::Job> {
    use jobs::job;
    let mut list = vec![
        job("ext4ro", ext4ro_probe),
        job("ramfs", ramfs_probe),
        job("posix-abi", posix_abi_boots),
        job("posix-abi-strict", posix_abi_strict),
        job("posix-orphans", posix_orphans),
        job("posix-threads", || posix_thread_first(false)),
        job("posix-threads rest", posix_thread_rest),
        job("posix-threads-stat-break", posix_thread_stat_break),
        job("posix-threads-spread-breaks", posix_thread_spread_breaks),
        job("posix-threads-handler-breaks", posix_thread_handler_breaks),
        job(
            "posix-threads-break-lock-hook",
            posix_thread_lock_hook_break,
        ),
        job(
            "posix-threads-break-lock-wait",
            posix_thread_lock_wait_break,
        ),
        job("posix-cancel-input", || posix_cancel_input_probe(false)),
        job("posix-shared", posix_shared_probe),
        job("posix-input", || posix_input_probe(false)),
        job("posix-interrupt", || posix_interrupt_probe(false)),
        job("posix-tty", || posix_tty_probe(false, false)),
        job("posix-tty-control-steps", posix_tty_control_steps),
        job("posix-tty-steps", || posix_tty_probe(false, true)),
        job("relibc-hello", relibc_hello_probe),
        job("core-probe", core_probe),
        job("core-probe breaks", core_probe_breaks),
        job("relibc-threads", || relibc_threads_probe(&qemu::VIRT)),
        job("relibc-threads breaks", relibc_threads_lazy_breaks),
        job("sched-recipe", sched_recipe),
        job("cxx-probe", || cxx_probe::probe(&qemu::VIRT)),
        job("gles-probe", || gles_probe::probe(&qemu::VIRT_1G, false)),
        job("gles-probe steps", || gles_probe::steps(&qemu::VIRT_1G)),
        job("deqp-smoke", || {
            deqp::smoke(&qemu::VIRT_1G, &deqp::Module::ALL)
        }),
        job("posix-files", posix_files_probe),
        job("posix-files steps", || posix_files_run(true)),
        job("posix-procs", || posix_procs_probe(&qemu::VIRT)),
        job("posix-procs kept-break", || {
            posix_procs_kept_break(&qemu::VIRT)
        }),
        job("posix-procs clock-break", || {
            posix_procs_clock_break(&qemu::VIRT)
        }),
        job("posix-procs free", || posix_procs_free(&qemu::VIRT)),
        job("posix-procs fork-stop-break", || {
            posix_procs_fork_stop_break(&qemu::VIRT)
        }),
        job("posix-procs deferred-stop-break", || {
            posix_procs_deferred_stop_break(&qemu::VIRT)
        }),
        job("posix-procs fork-lock-break", || {
            posix_procs_fork_lock_break(&qemu::VIRT)
        }),
        // The probes of faults, signals and mprotect on the Cortex-A53 with
        // the kernel entered at EL2, as on the PinePhone.
        job("posix-procs EL2", || posix_procs_probe(&qemu::VIRT_EL2)),
        job("posix-map EL2", || posix_map_on(&qemu::VIRT_EL2)),
        job("posix-interrupt EL2", || {
            posix_interrupt_on(false, Some(&qemu::VIRT_EL2))
        }),
        job("posix-spawn-churn", || posix_spawn_churn_probe(&qemu::VIRT)),
        job("posix-shares", || posix_shares_probe(&qemu::VIRT)),
        job("posix-shares smp 4", || {
            qemu::on_cpus(SMP_CPUS, || posix_shares_probe(&qemu::VIRT))
        }),
        job("posix-map", posix_map_probe),
        job("posix-map big", posix_map_big_probe),
        job("posix-so", posix_so_probe),
        job("kit-probe", posix_net::kit_probe),
        job("posix-resources", posix_resources_probe),
        job("posix-sync", posix_sync_probe),
        job("posix-math", posix_math_probe),
        job("posix-park", posix_park_probe),
        job("posix-fifo", posix_fifo_probe),
        job("posix-fifo steps", || posix_fifo_run(true)),
        job("posix-lifetimes", || posix_lifetimes_probe(&qemu::VIRT)),
        job("posix-lock-ring", || posix_lock_ring_probe(&qemu::VIRT)),
        job("posix-lock-core", || {
            posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Core)
        }),
        job("posix-lock-pages", || {
            posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Pages)
        }),
        job("posix-lock-queue-core", || {
            posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Fifo)
        }),
        job("posix-jobs", posix_jobs_probe),
        job("loader-channels", loader_channels_probe),
        job("image-gates", || image_gates_probe(false, false)),
        job("ramfs-cleanup", ramfs_cleanup_probe),
        // The budgets of the three general services: the account of each `serve` budget and the
        // victim's cycles are gated (the victim's share is printed, stafeto/stafeto#430), and
        // `budget-breaks` runs the kernel and init breaks and the images in which a service binds
        // no budget, each of which the gates must fail.
        job("service-budget", || service_budget::run(&[])),
        // The probe of the time budgets on one CPU and on four: the breaks below
        // judge a broken kernel alone.
        job("budget-hog", || budget_hog::run(&[])),
        // The lines of init's journal for a budget that overruns in every period, under -icount:
        // the passing probe, whose breaks are `budget-breaks journal`.
        job("budget-journal", || budget_journal::run(&[])),
        // One job for each part of `budget-breaks`, so that a run can put them in its pool.
        job(budget_hog::PARTS[0].0, budget_hog::PARTS[0].1),
        job(budget_hog::PARTS[1].0, budget_hog::PARTS[1].1),
        job(budget_hog::PARTS[2].0, budget_hog::PARTS[2].1),
        job(budget_hog::PARTS[3].0, budget_hog::PARTS[3].1),
        job(budget_hog::PARTS[4].0, budget_hog::PARTS[4].1),
        job(budget_hog::PARTS[5].0, budget_hog::PARTS[5].1),
        job(budget_hog::PARTS[6].0, budget_hog::PARTS[6].1),
        job(budget_hog::PARTS[7].0, budget_hog::PARTS[7].1),
        job(budget_hog::PARTS[8].0, budget_hog::PARTS[8].1),
        job(budget_hog::PARTS[9].0, budget_hog::PARTS[9].1),
        job(budget_hog::PARTS[10].0, budget_hog::PARTS[10].1),
        job(budget_hog::PARTS[11].0, budget_hog::PARTS[11].1),
        job("posix-poll", posix_poll_probe),
        job("posix-poll breaks", posix_poll_breaks),
        job("posix-resources breaks 1", || posix_resources_breaks(0)),
        job("posix-resources breaks 2", || posix_resources_breaks(1)),
        job("posix-resources breaks 3", || posix_resources_breaks(2)),
        job("layer-probe", || layer_probe::dispatch(&[])),
        job("layer-probe steps", || {
            layer_probe::dispatch(&["steps".to_owned()])
        }),
        job("posix-fdx", || posix_fdx::probe(&[])),
        job("posix-fdx-steps", posix_fdx::steps),
        job("posix-fdx-breaks", posix_fdx::breaks),
        job("wl-pair", || wl_pair::run(&[])),
        job("wl-pair-breaks", || wl_pair::run(&["breaks".to_owned()])),
        job("wl-pair-stress", || wl_pair::run(&["stress".to_owned()])),
        job("posix-sock", posix_sock_probe),
        job("posix-sock-steps", posix_sock_steps),
        job("posix-ipc", posix_ipc_probe),
        job("posix-ipc-break-fork-ended", posix_ipc_fork_ended_break),
        job("posix-ipc-steps", posix_ipc_steps),
        job("posix-pty", posix_pty_probe),
        job("posix-pty-steps", posix_pty_steps),
        // BusyBox on relibc guards the C surface (5a').
        job("busybox", busybox_probe),
        job("ash", ash_probe),
        job("ash-dialog", ash_dialog),
        job("nano-dialog", nano_dialog::nano_dialog),
        job("htop-dialog", htop_dialog::htop_dialog),
        job("cpus-dialog smp 1", || cpus_dialog::cpus_dialog(1)),
        job("cpus-dialog smp 4", || cpus_dialog::cpus_dialog(SMP_CPUS)),
        job("smp-speedup", || smp_speedup::command(false)),
        job("script-exec", || script_exec::script_exec(false)),
        job("script-exec breaks", || script_exec::script_exec(true)),
        job("ncdu-dialog", ncdu_dialog::ncdu_dialog),
        job("proc-budgets", proc_budgets::proc_budgets),
        job("proc-budgets breaks", proc_budgets::breaks),
        job("doom-headless", || doom::doom_headless(&qemu::VIRT)),
        job("ash-shell-exit", ash_shell_exit),
        job("ramfs-room", || ramfs_room::ramfs_room(false)),
        job("ramfs-room break", || ramfs_room::ramfs_room(true)),
        job("bash-shell-exit", bash_dialog::bash_shell_exit),
        job("bash-dialog", bash_dialog::bash_dialog),
        job("ls", ls_probe),
        // One round of the benchmark under -icount: its rows are whole and
        // the path of pthread_kill stays under S5_ICOUNT_MAX.
        job("rtbench-short", || rtbench2::short(rtbench2::Short::Icount)),
        job("boot 512M GICv2", || {
            boot_smoke(&qemu::VIRT, GIC_V2_LINE).map(drop)
        }),
        job("boot 512M GICv3", || {
            boot_smoke(&qemu::VIRT_V3, GIC_V3_LINE).map(drop)
        }),
        job("boot EL2 GICv2", || {
            boot_smoke(&qemu::VIRT_EL2, GIC_V2_LINE).map(drop)
        }),
        job("boot EL2 GICv3", || {
            boot_smoke(&qemu::VIRT_EL2_V3, GIC_V3_LINE).map(drop)
        }),
        job("boot 2G", two_gib_boot),
        job("efi EFI", || efi::run(&["EFI".to_string()])),
        job("efi EFI_EL2", || efi::run(&["EFI_EL2".to_string()])),
        job("efi breaks", efi::breaks),
        job("efi time", efi::time),
        job("efi ladder", || efi_ladder::run(&[])),
        job("efi ladder break", || {
            efi_ladder::run(&["break".to_string()])
        }),
        job("safe mode", || safe_mode::run(&[])),
        job("safe mode console", || {
            safe_mode::run(&["console".to_string()])
        }),
        job("safe mode break", || safe_mode::run(&["break".to_string()])),
        // The server key of the VPN image from the TPM to a completed handshake: the loader of
        // `vpn-identity` and the kernel under edk2 with swtpm (eight boots to the shell), then the
        // VPN image on the same route with the fake of the metadata service and the user-space
        // peer of lib/wg (five boots): the same public key over a restart of `wgd` and over a
        // second boot of one TPM state, `identity boot`, a TPM that failed. Its break gives every
        // instance of `wgd` a fresh key and the probe must see it.
        job("efi identity", || {
            efi_tpm::identity().and_then(|()| efi_vpn::run())
        }),
        job("efi identity break-key", efi_vpn::break_key),
        // The VPN image writes nothing to its root disk: the host counts the requests of the
        // NVMe controller through a boot, two handshakes, a restart of `wgd` and the orderly
        // stop; its break writes one sector in the loader and the count must catch it. The
        // plan of `aws image --kind vpn` builds the real image and its disk and calls no AWS.
        job("vpn writes", || vpn_writes::run(&[])),
        job("vpn writes break", || {
            vpn_writes::run(&["break".to_owned()])
        }),
        job("vpn image plan", aws::vpn_plan),
        job("smp 4 GICv2", || smp_boot(&qemu::VIRT, GIC_V2_LINE)),
        job("smp 4 GICv3", || smp_boot(&qemu::VIRT_V3, GIC_V3_LINE)),
        job("smp 4 EL2 GICv2", || smp_boot(&qemu::VIRT_EL2, GIC_V2_LINE)),
        job("smp 4 EL2 GICv3", || {
            smp_boot(&qemu::VIRT_EL2_V3, GIC_V3_LINE)
        }),
        job("smp 4 CPU_ON refused", smp_cpu_on),
        job("smp 40 CPUs", smp_left_out),
        job("smp two redistributor regions", smp_split_redist),
        job("smp 32 CPUs", smp_32),
        job("its int", its_int),
        job("its drop", its_drop),
        job("its lpis", its_lpis),
        job("its breaks", its_breaks),
        job("seed breaks", seed_breaks),
        job("cmd queue break", smp_stacks::cmd_queue_break),
        job("reclaim spaces break", smp_stacks::reclaim_break),
        job("fp switch break", smp_stacks::fp_switch_break),
        job("smp 4 stacks", smp_stacks::smp_stacks),
        job("device tree", device_tree::run),
        job("pi5 ssh", || pi5_ssh::run(&[])),
        job("console strip break", console_strip_break),
        job("random breaks", entropy::random_breaks),
        job("random restart breaks", entropy::random_restart_breaks),
        job("entropy seed", entropy::seed_probe),
        job("its slow", its_slow),
        job("its mapped", its_mapped),
        job("lpi gate", lpi_gate::run),
        job("llq kernel", llq_kernel),
        job("lazy kernel", lazy_kernel),
        job("quota refund", quota_refund),
        job("debug breaks 1", || debug_breaks::run(Some("1"))),
        job("debug breaks 2", || debug_breaks::run(Some("2"))),
        job("debug breaks 3", || debug_breaks::run(Some("3"))),
        job("debug breaks 4", || debug_breaks::run(Some("4"))),
        job("debug breaks 5", || debug_breaks::run(Some("5"))),
        job("debug breaks 6", || debug_breaks::run(Some("6"))),
        job("debug breaks 7", || debug_breaks::run(Some("7"))),
        job("suspend continuation", suspend_continuation),
        job("shell level", shell_level),
        job("sctlr cpus", sctlr_cpus),
        job("map hold", map_hold),
        job("smp 4 window", smp_window),
        // Two faults of the test init that its tests must fail (`smp-test-breaks`).
        job("smp 4 test breaks", smp_test_breaks),
        job("smp 4 asid", || smp_asid(None)),
        // The tests of SMP stage 4 on four CPUs, with the whole test init
        // (the other stages of SMP, 5 and 6, bring the rest of ci to four).
        job("smp 4 probes GICv2", || {
            init_tests_on(&qemu::VIRT, false, SMP_CPUS).map(drop)
        }),
        job("smp 4 probes GICv3", || {
            init_tests_on(&qemu::VIRT_V3, false, SMP_CPUS).map(drop)
        }),
        // The same with the checks of OBJ, which stop the kernel at a take
        // inside a section and at a link changed outside one, on the paths
        // that only several CPUs reach (commands between CPUs, the
        // reclamation after a quiescent period, the slow change of an ASID).
        job("smp 4 checks", || {
            init_tests_in(Variant::SmpChecks, &qemu::VIRT_V3, false, SMP_CPUS).map(drop)
        }),
        job("smp 4 probes EL2 GICv2", || {
            init_tests_on(&qemu::VIRT_EL2, false, SMP_CPUS).map(drop)
        }),
        job("smp 4 probes EL2 GICv3", || {
            init_tests_on(&qemu::VIRT_EL2_V3, false, SMP_CPUS).map(drop)
        }),
        // Guests that run on several CPUs at once, on four beside their runs
        // on one: the threads of the pthread probe, the processes (limit
        // 180 s), the threads of relibc, the locks of the layer and the RAM
        // file system. Not here
        // (docs/smp.md): the probes of the shell and of the services whose
        // watchdogs a boot that TCG makes slow on four CPUs (the
        // invalidations of the TLB reach every CPU, each one stops them all)
        // overruns.
        job("posix-threads smp 4", || {
            qemu::on_cpus(SMP_CPUS, || posix_thread_probe(false))
        }),
        job("posix-map smp 4", || {
            qemu::on_cpus(SMP_CPUS, posix_map_probe)
        }),
        job("posix-procs smp 4", || {
            qemu::on_cpus(SMP_CPUS, || posix_procs_probe(&qemu::VIRT))
        }),
        job("relibc-hello smp 4", || {
            qemu::on_cpus(SMP_CPUS, relibc_hello_probe)
        }),
        job("relibc-threads smp 4", || {
            qemu::on_cpus(SMP_CPUS, || relibc_threads_probe(&qemu::VIRT))
        }),
        job("posix-sync smp 4", || {
            qemu::on_cpus(SMP_CPUS, posix_sync_probe)
        }),
        job("posix-lock-core smp 4", || {
            qemu::on_cpus(SMP_CPUS, || {
                posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Core)
            })
        }),
        job("posix-lock-queue-core smp 4", || {
            qemu::on_cpus(SMP_CPUS, || {
                posix_lifetimes_run(&qemu::VIRT, LifetimeProbe::Fifo)
            })
        }),
        job("ramfs smp 4", || qemu::on_cpus(SMP_CPUS, ramfs_probe)),
        job("console dialog 512M", || console_dialog(&qemu::VIRT)),
        job("trace dialog 512M", || trace_dialog(&qemu::VIRT)),
        job("console dialog GICv3", || console_dialog(&qemu::VIRT_V3)),
        job("bad boot images", bad_boot_images_stop_the_boot),
        job("init fault", init_fault_stops_the_machine),
        job("panic log", panic_prints_the_log_nobody_showed),
        job("fault report", fault_report),
        job("smp 4 cpu check", smp_cpu_check),
        job("smp 4 console lines", smp_console),
        job("stack overflow", stack_overflow_report),
        job("test build symbols", test_build_carries_test_symbols),
        job("strict panic", strict_panic_only_in_checked_programs),
        job("no u128 division", no_u128_division_is_linked),
        job("shipping init", shipping_init_has_no_test_table),
        job("init tests 512M icount", || {
            init_tests(&qemu::VIRT, true).map(drop)
        }),
        job("init tests 2G icount", || {
            init_tests(&qemu::VIRT_2G, true).map(drop)
        }),
        job("service tests 512M", || svc_tests(&qemu::VIRT).map(drop)),
        job("svc-break-start-watch", svc_break_start_watch),
        job("service tests GICv3", || {
            svc_tests(&qemu::VIRT_V3).map(drop)
        }),
        job("bad tables", bad_tables_are_refused),
        job("init end off", init_end_off),
        job("init end reset", init_end_reset),
        job("watchdog probe", watchdog_probe::probes),
        job("watchdog breaks", watchdog_probe::init_breaks),
        job("watchdog breaks kernel", watchdog_probe::kernel_breaks),
        job("power button", || power_button(&qemu::VIRT)),
        job("power button seen break", power_button_seen_break),
        job("power button GICv3", || power_button(&qemu::VIRT_V3)),
        job("kernel tests 512M", || {
            kernel_tests(&qemu::VIRT, Variant::Test).map(drop)
        }),
        // The kernel with the trace events in the log's rings.
        job("kernel tests 512M trace", || {
            kernel_tests(&qemu::VIRT, Variant::Trace).map(drop)
        }),
        job("kernel tests 2G", || {
            kernel_tests(&qemu::VIRT_2G, Variant::Test).map(drop)
        }),
        job("kernel tests GICv3", || {
            kernel_tests(&qemu::VIRT_V3, Variant::Test).map(drop)
        }),
        // The same tests on four CPUs: the harness runs their code on CPU 0
        // and the others schedule and pass their quiescent points.
        job("kernel tests smp 4", || {
            qemu::on_cpus(SMP_CPUS, || {
                kernel_tests(&qemu::VIRT_2G, Variant::Test).map(drop)
            })
        }),
        job("kernel tests EL2", || {
            kernel_tests(&qemu::VIRT_EL2, Variant::Test).map(drop)
        }),
        job("kernel tests 512M icount", || {
            kernel_tests(&qemu::VIRT, Variant::TestIcount).map(drop)
        }),
        job("kernel tests 512M icount-stamps", || {
            kernel_tests(&qemu::VIRT, Variant::TestIcountStamps).map(drop)
        }),
        job("kernel tests 512M icount stamps-detail", || {
            detail_holds(&qemu::VIRT)
        }),
        job("kernel tests 2G icount", || {
            kernel_tests(&qemu::VIRT_2G, Variant::TestIcount).map(drop)
        }),
        job("tty", || tty_probe(false)),
        job("console-lines", console_lines::probe),
        job("console-flood", console_flood::probe),
        // The sampler of the program counter (stafeto#953): the probe on QEMU, the breaks it
        // must catch, the kernel tests under -icount with it in, and the kernel without it
        // with the code it had.
        job("pc-profile", pc_profile::probe),
        job("pc-breaks", pc_profile::breaks),
        job("pc-identity break", pc_profile::identity_break),
        job("pc-identity", || pc_profile::identity(&[])),
        job("kernel tests 512M stamps-pc", || {
            kernel_tests(&qemu::VIRT, Variant::TestStampsPc).map(drop)
        }),
        // The entropy device's driver under -icount, its steps measured.
        job("entropy", || entropy::probe(&qemu::VIRT)),
        // The bus walk of QEMU's `virt` with the disk: the numbers of
        // virtio_pci::qemu against the machine.
        job("pci-walk", || pci_walk::command_qemu(&[])),
        // The disk service on virtio-blk-pci: refusals, a pattern written
        // and flushed, CANCEL, the file read again after a new start of
        // QEMU and a restart of the service; the steps under -icount.
        job("blk-probe", || blk_probe::probe(&qemu::VIRT, true)),
        // The same on the GICv3 machine, without the steps.
        job("blk-probe GICv3", || {
            blk_probe::probe(&qemu::VIRT_V3, false)
        }),
        // The errors the host injects into a flush and a read reach the
        // client of the service.
        job("blk-faults", || blk_probe::faults(&qemu::VIRT)),
        // The package service on that disk: a store the host wrote is attached,
        // a disk of zeros is formatted, and under -icount its steps are measured.
        job("store-probe", || store_probe::command(&[])),
        job("nvme-persist", || store_probe::nvme_persist(&[])),
        job("nvme-persist breaks", || {
            store_probe::nvme_persist(&["breaks".to_string()])
        }),
        job("nvme-persist lba4096", || {
            store_probe::nvme_persist(&["lba4096".to_string()])
        }),
        job("nvme-persist mdts1", || {
            store_probe::nvme_persist(&["mdts1".to_string()])
        }),
        job("nvme-persist steps", || {
            store_probe::nvme_persist(&["steps".to_string()])
        }),
        job("nvme-persist key", || {
            store_probe::nvme_persist(&["key".to_string()])
        }),
        job("nvme-persist key nodisk", || {
            store_probe::nvme_persist(&["key".to_string(), "nodisk".to_string()])
        }),
        job("nvme-persist key wrongdisk", || {
            store_probe::nvme_persist(&["key".to_string(), "wrongdisk".to_string()])
        }),
        job("nvme-persist key wrongdisk breaks", || {
            store_probe::nvme_persist(&[
                "key".to_string(),
                "wrongdisk".to_string(),
                "breaks".to_string(),
            ])
        }),
        job("nvme-persist key wrongdisk blank", || {
            store_probe::nvme_persist(&[
                "key".to_string(),
                "wrongdisk".to_string(),
                "blank".to_string(),
            ])
        }),
        job("nvme-persist key wrongdisk blank breaks", || {
            store_probe::nvme_persist(&[
                "key".to_string(),
                "wrongdisk".to_string(),
                "blank".to_string(),
                "breaks".to_string(),
            ])
        }),
        job("nvme-persist key foreign", || {
            store_probe::nvme_persist(&["key".to_string(), "foreign".to_string()])
        }),
        job("nvme-persist key image", || {
            store_probe::nvme_persist(&["key".to_string(), "image".to_string()])
        }),
        job("nvme-persist key image grown", || {
            store_probe::nvme_persist(&[
                "key".to_string(),
                "image".to_string(),
                "grown".to_string(),
            ])
        }),
        job("nvme-persist upgrade", || {
            store_probe::nvme_persist(&["upgrade".to_string()])
        }),
        job("nvme-persist blk-probe", || {
            store_probe::nvme_persist(&["blk-probe".to_string()])
        }),
        job("nvme-persist shutdown", || {
            store_probe::nvme_persist(&["shutdown".to_string()])
        }),
        job("nvme-persist stop-handlers", || {
            store_probe::nvme_persist(&["stop-handlers".to_string()])
        }),
        job("nvme-persist stop-handlers breaks", || {
            store_probe::nvme_persist(&["stop-handlers".to_string(), "breaks".to_string()])
        }),
        job("store-probe steps", || {
            store_probe::command(&["steps".into()])
        }),
        // The service built to stop at each crash point, the machine killed there and started
        // again on the same disk: the store is the whole old state or the whole new one.
        job("store-crash", || store_probe::crash(&[])),
        // The data file service: files made, synced, renamed and removed on littlefs, the same tree
        // after a new start of QEMU.
        job("data-probe", data_probe::probe),
        // The disk service over a partition of the SD card, and the data volume on it.
        job("sd-probe", sd_probe::probe),
        job("sd-breaks", sd_probe::breaks),
        // A hostile call beside an honest one on a file (issue 1134), and the break it catches.
        job("data-probe lease", data_probe::lease),
        job("data-probe lease break", data_probe::lease_break),
        job("data-probe lease turns break", data_probe::turns_break),
        // The disk service crashed while the probe writes, and the breaks of following its new
        // instance (stafeto#1683).
        job("data-probe reconnect", data_probe::reconnect),
        job("data-probe reconnect breaks", data_probe::reconnect_breaks),
        // The service built to stop after a chosen sector of its series, the machine killed there and
        // started again on the same disk: every synced step is there and no file is torn.
        job("data-crash", || data_probe::crash(&[])),
        // A record that waits for the package service's READY starts after it, at the
        // deadline of the wait, and when the service ends first.
        job("init-wait", || init_wait::command(&[])),
        // Services whose loops start later than the watchdog allows after their REGISTER (a
        // CONNECT init holds back; a long start of the loop) are not found silent, and each of
        // the two fixes undone fails the probe.
        job("late-connect", || late_connect::run(&[])),
        job("late-connect breaks", late_connect::breaks),
        // On a very slow machine init's watch finds no healthy service silent and still a
        // spinning one, and its breaks are caught.
        job("watch-slow", || watch_slow::run(&[])),
        job("watch-slow breaks", watch_slow::breaks),
        // The policy for a silent service that is never restarted, on the image kind of AWS.
        job("never-policy", || never_policy::run(&[])),
        job("never-policy breaks", never_policy::breaks),
        // The place Packages of the start area in fork, spawn and exec, and the right of the
        // superuser alone through it.
        job("pkg-slot", || pkg_slot::probe(&qemu::VIRT)),
        // The service built with no place kept for the root: a user's full table stops the
        // verification of a set-ID start, which the probe must catch.
        job("pkg-slot breaks", || pkg_slot::breaks(&qemu::VIRT)),
        job("posix-random", || entropy::random_probe(&qemu::VIRT)),
        job("posix-random-steps", entropy::random_steps),
        job("posix-random-restart", entropy::random_restart),
        job("posix-random-rejoin-steps", entropy::random_rejoin_steps),
        job("posix-random-net", || entropy::random_net(false)),
        job("posix-random-net-steps", || entropy::random_net(true)),
        job("posix-random-net-two", || entropy::random_net_two(false)),
        job("posix-random-net-two-steps", || {
            entropy::random_net_two(true)
        }),
        job("posix-display", || posix_display::probe(&qemu::VIRT)),
        job("data-posix cache-breaks", || {
            data_posix::cache_breaks(&qemu::VIRT)
        }),
        job("data-posix", || {
            data_posix::probe(data_posix::Mode::Read, &qemu::VIRT)
        }),
        job("data-posix write", || {
            data_posix::probe(data_posix::Mode::Write, &qemu::VIRT)
        }),
        // The large calls on /data through the window: 64 MiB against the bounds of the plan, the
        // atomicity of a call, the lease, signals, fork and a restart in the middle of a call, and
        // the steps of the service under -icount.
        job("data-fast", || {
            data_posix::probe(data_posix::Mode::Fast, &qemu::VIRT)
        }),
        // The break that flushes the disk after every 16th write: the counts of the fast probe
        // (flushes and jobs of each phase, with no limit of time) must fail it.
        job("data-fast breaks", || data_posix::fast_break(&qemu::VIRT)),
        job("data-atomic", || {
            data_posix::probe(data_posix::Mode::Atomic, &qemu::VIRT)
        }),
        job("data-posix atomic-break", || {
            let all = data_posix::BREAKS.map(|b| b.0).join(",");
            data_posix::atomic_break(&all, &qemu::VIRT)
        }),
        job("data-posix walk", || data_posix::walk(false, &qemu::VIRT)),
        job("data-posix walk breaks", || {
            data_posix::walk(true, &qemu::VIRT)
        }),
        job("data-posix crash", || {
            data_posix::command(&["crash".to_owned()], &qemu::VIRT)
        }),
        job("data-steps", || data_posix::steps(&qemu::VIRT)),
        // The names of the layered root over the live layer on the volume, read only.
        job("layer-names-probe", || layer_names::probe(&qemu::VIRT)),
        // The steps of the layer service under -icount with the names probe: SESSION through the
        // root counts the places of the table of sessions, and no step may pass 0.9 B.
        job("layer-names-probe steps", || {
            layer_names::steps(&qemu::VIRT)
        }),
        job("layer-names-probe breaks", || {
            layer_names::breaks(&qemu::VIRT)
        }),
        // The steps of the layer service at the scale of its limits (8,192 names, a path of 253
        // components, a merged listing of 1,024 names), none over 0.9 B; the break that walks the
        // layer in one step must fail the gate.
        job("layer-steps", || layer_steps::probe(&qemu::VIRT)),
        // The cold walk of the data file service under the layer service (#922): the steps of the
        // loop, the STAT, the changes and the signal through a walk of 24 s, and its seven breaks.
        job("layer-steps walk", || layer_steps::walk(&qemu::VIRT)),
        // The layer service and the data file service end and come back under a program that
        // keeps working (STALE for the descriptions of the old instance); the break that gives
        // every instance one epoch must fail it.
        job("layer-restart", || layer_restart::probe(&qemu::VIRT)),
        job("layer-restart breaks", || {
            layer_restart::breaks(&qemu::VIRT)
        }),
        // The POSIX layer on the layered root: the paths, descriptions, fork, spawn and exec, the
        // rights, the refusals of writes and the session in the slot of a set-ID program.
        job("layer-posix", || layer_posix::probe(&qemu::VIRT)),
        job("layer-posix breaks", || layer_posix::breaks(&qemu::VIRT)),
        // The changes of names on the layer (create, write, mkdir, unlink and rmdir of the lower
        // names as marks of deletion, an opaque directory, rename, symbolic links, the rights), and
        // a second boot on the same disk that sees the same names.
        job("layer-posix write", || layer_posix::write(&qemu::VIRT)),
        job("layer-posix write breaks", || {
            layer_posix::write_breaks(&qemu::VIRT)
        }),
        // The copy up of a lower file on its first write (the wait of the program for the copy, the
        // number, owner, mode and times of the lower file kept, an empty copy for a cut, a lower
        // directory and a lower link, a program that is never copied, two writers and one copy,
        // a signal during the wait) and a second boot on the same disk that sees the copies.
        job("layer-posix copy", || layer_posix::copy(&qemu::VIRT)),
        job("layer-posix copy breaks", || {
            layer_posix::copy_breaks(&qemu::VIRT)
        }),
        // The names that change while a copy goes on, more files than places for copies, a copy on
        // a volume too small for it, and the cut of the power in the middle of a copy and of a
        // rename of a lower name.
        job("layer-posix copy race", || {
            layer_posix::copy_race(&qemu::VIRT)
        }),
        job("layer-posix copyfull", || {
            layer_posix::copy_place(&qemu::VIRT)
        }),
        job("layer-posix copyfull breaks", || {
            layer_posix::copy_place_breaks(&qemu::VIRT)
        }),
        job("layer-posix copy full", || {
            layer_posix::copy_full(&qemu::VIRT)
        }),
        job("layer-posix copy full breaks", || {
            layer_posix::copy_full_breaks(&qemu::VIRT)
        }),
        // The layer service and the data file service end between the commit of a change and its
        // answer: the change is EIO and made once, a read goes on once with the next instance;
        // and the break that sends a change again.
        job("layer-posix restart", || layer_posix::restart(&qemu::VIRT)),
        job("layer-posix restart breaks", || {
            layer_posix::restart_breaks(&qemu::VIRT)
        }),
        // A build of the index of about 40 s (the layer service with `probe-slow-build`): the programs
        // wait for the event READY with no window, a signal ends the wait, init keeps the service; and
        // its three breaks.
        job("layer-posix building", || {
            layer_posix::building(&qemu::VIRT)
        }),
        job("layer-posix building breaks", || {
            layer_posix::building_breaks(&qemu::VIRT)
        }),
        // Calls of a running program across a restart of the service and a ROLLBACK, 8,192 names; and
        // its break.
        // A build that stalls: the watch ends the instance three times (exit code 8) and init marks the
        // service broken; and the break that leaves the build unwatched.
        job("layer-posix building stall", || {
            layer_posix::stall_breaks(&qemu::VIRT)
        }),
        // 24 threads of one process in a storm of stats: no EMFILE (the file service's limit of the
        // path jobs of a session is retried); and its break.
        job("layer-posix statstorm", || {
            layer_posix::statstorm(&qemu::VIRT)
        }),
        job("layer-posix statstorm breaks", || {
            layer_posix::statstorm_breaks(&qemu::VIRT)
        }),
        job("layer-posix restartloop", || {
            layer_posix::restartloop(&qemu::VIRT)
        }),
        job("layer-posix restartloop breaks", || {
            layer_posix::restartloop_breaks(&qemu::VIRT)
        }),
        // Three instances of the layer service in a row end at their first request, under two
        // threads that stat (#916); and the break that sends a read request again once.
        job("layer-posix diechain", || {
            layer_posix::diechain(&qemu::VIRT)
        }),
        job("layer-posix diechain breaks", || {
            layer_posix::diechain_breaks(&qemu::VIRT)
        }),
        // A request that ends the service every time: four instances end, then EIO, and init marks
        // nothing broken (#916); and the break with no limit.
        job("layer-posix poison", || layer_posix::poison(&qemu::VIRT)),
        job("layer-posix poison breaks", || {
            layer_posix::poison_breaks(&qemu::VIRT)
        }),
        // The stack of layers: a freeze of the live layer, the names over the frozen layer (a write
        // copies up, a removal marks, a rename), a freeze with a writer, the open files of a layer,
        // and a second boot that builds the stack from the volume; and its breaks.
        job("layer-posix freeze", || layer_posix::freeze(&qemu::VIRT)),
        job("layer-posix freeze breaks", || {
            layer_posix::freeze_breaks(&qemu::VIRT)
        }),
        // The check of a sealed layer and the start from its MANIFEST, on a disk the host changes
        // between three boots; the seal cut in the middle and resumed; and the break of the check.
        job("layer-tamper", || layer_tamper::tamper(&qemu::VIRT)),
        job("layer-tamper breaks", || layer_tamper::breaks(&qemu::VIRT)),
        // The command `layer` in the shell of the image of the try-out on QEMU, over two boots with
        // a byte of a sealed layer changed between them; and the command that exits 0 after a
        // difference. Both in the group `net`, which builds the packages of that image.
        job("layer-cli", layer_cli::probe),
        job("layer-cli breaks", layer_cli::breaks),
        job("layer-cut seal", || layer_tamper::cut(&[], &qemu::VIRT)),
        // ROLLBACK, REMOVE and SQUASH: three layers and a live one, a rollback and a rollback
        // forward, a removal and a squash, and a second boot; and each operation cut at the
        // points of its writes and of its moves, a boot pair for each.
        job("layer-posix rollback", || {
            layer_posix::rollback(&qemu::VIRT)
        }),
        job("layer-posix rollback breaks", || {
            layer_posix::rollback_breaks(&qemu::VIRT)
        }),
        job("layer-cut freeze", || {
            layer_cut_ops::cut("freeze", &[], &qemu::VIRT)
        }),
        job("layer-cut rollback", || {
            layer_cut_ops::cut("rollback", &[], &qemu::VIRT)
        }),
        job("layer-cut squash", || {
            layer_cut_ops::cut("squash", &[], &qemu::VIRT)
        }),
        job("layer-cut remove", || {
            layer_cut_ops::cut("remove", &[], &qemu::VIRT)
        }),
        job("layer-cut copy", || {
            layer_posix::cut(&["copy".to_owned()], &qemu::VIRT)
        }),
        job("layer-cut breaks", || {
            layer_posix::cut(&["breaks".to_owned()], &qemu::VIRT)
        }),
        job("layer-posix ash", || layer_posix::ash(&qemu::VIRT)),
        // A script of a layer of the user runs through its interpreter (the interpreter checked as
        // every program is), and the machine with no data volume has the root in memory and the
        // write guard of the RAM file service is on only once the layer service is ready.
        job("layer-posix script", || layer_posix::script(&qemu::VIRT)),
        job("layer-posix script breaks", || {
            layer_posix::script_breaks(&qemu::VIRT)
        }),
        job("layer-posix boot", || layer_posix::boot_check(&qemu::VIRT)),
        job("layer-posix boot breaks", || {
            layer_posix::boot_breaks(&qemu::VIRT)
        }),
        job("layer-posix growth", || layer_posix::growth(&qemu::VIRT)),
        job("layer-posix growth breaks", || {
            layer_posix::growth_breaks(&qemu::VIRT)
        }),
        // No layer service in the image: the process service says ABSENT, and the program does not
        // wait for a root that never comes.
        job("data-posix absent-break", || {
            data_posix::absent_break(&qemu::VIRT)
        }),
        job("vi-dialog", vi_dialog::vi_dialog),
        // The window library of C programs against QEMU's screenshots.
        job("posix-window", || posix_window::probe(&qemu::VIRT)),
        // The window library in a dynamic program on libc.so.
        job("window-so", || window_so::probe(&qemu::VIRT)),
        // poll, select and epoll on the descriptor of the windows with a socket.
        job("window-poll", || window_so::poll(&qemu::VIRT)),
        // The manager's calls of the C library over a compositor with a keyboard
        // and a tablet on transports of their own, a key and a click from QEMU.
        job("desk-probe --api", || desk::api(&qemu::VIRT)),
        // The manager `desk` itself over the same devices: frames, the panel, a
        // drag, focus, Super and Tab, the close button and SIGTERM, a restart.
        job("desk-probe", || desk::probe(&qemu::VIRT)),
        // The manager with a panel, six frames and six clients of 400 by 300
        // (13 windows), then with sixteen: every window made, one mapping a buffer.
        job("desk-probe many", || {
            desk::command(&["many".to_owned()], &qemu::VIRT)
        }),
        job("desk-probe sixteen", || {
            desk::command(&["sixteen".to_owned()], &qemu::VIRT)
        }),
        // The same 13 windows under -icount: the steps judged by the gates.
        job("desk-probe many steps", || {
            desk::command(&["many".to_owned(), "steps".to_owned()], &qemu::VIRT)
        }),
        // OpenWF Display over the driver alone: the frames against QEMU's
        // screenshot, the scanout and cursor trace, the driver's steps.
        job("wfd-probe", || wfd::probe(&qemu::VIRT)),
        // OpenWF Composition over the compositor: two scenes (elements of one
        // to one scale, quarter turns, the filters none and faster, a global alpha
        // and a mask) against the host's frames and QEMU's screenshot, a scene of
        // a window of the first revision shown straight, the service's counters,
        // then the steps of the compositor and the driver.
        job("wfc-probe", || wfc::probe(&qemu::VIRT, true)),
        // The screen and the keys of libc.so against QEMU's screenshots and
        // the keys of its monitor.
        job("display-probe", || display_probe::probe(&qemu::VIRT)),
        // The same on a screen of 1024 by 768, the mode the device is given in its properties and
        // the driver reads (`--screen`).
        job("display-probe 1024x768", || {
            qemu::with_screen(LARGE_SCREEN, || display_probe::probe(&qemu::VIRT))
        }),
        // The display service on virtio-gpu: the screen against QEMU's
        // screenshot, then its steps under -icount.
        job("gpu-probe", || gpu_probe::probe(&qemu::VIRT)),
        job("gpu-probe 1024x768", || {
            qemu::with_screen(LARGE_SCREEN, || gpu_probe::probe(&qemu::VIRT))
        }),
        // A device of 1920 by 1080 (over the bounds), of 800 by 600 and a plain device (over the
        // buffers of the shipped image): the screen is 640 by 400 and the console says why.
        job("gpu-probe refuse", || gpu_probe::refuse(&qemu::VIRT)),
        // The composition service on that driver: windows against QEMU's
        // screenshot, the end of a process, a program of the first
        // revision, then the steps of the services under -icount.
        job("comp-probe", || comp_probe::probe(&qemu::VIRT)),
        // On a screen of 1024 by 768 as well; it moves to the nightly run when #772 brings one.
        job("comp-probe 1024x768", || {
            qemu::with_screen(LARGE_SCREEN, || comp_probe::probe(&qemu::VIRT))
        }),
        // The same service when the screen opens late, from a request: the
        // frame buffer mapped in portions and the longest step of that work.
        job("comp-late-probe", || comp_probe::late(&qemu::VIRT)),
        // The four deliberate breaks of the windows' mappings, each caught.
        job("comp-probe breaks", || comp_probe::breaks(&qemu::VIRT)),
        // The frame time under the loads: ten phases on one boot under
        // -icount, and the waits of the compositor's steps.
        job("frame-probe", || frame_probe::probe(&[])),
        // The same on a screen of 1024 by 768 (`cargo xtask frame-probe --screen 1024x768` by
        // hand). A timing probe that failed once under the load of a host stays out of the lists of
        // a request: it runs in the nightly run (stafeto/stafeto#772).
        job("frame-probe 1024x768", || {
            qemu::with_screen(LARGE_SCREEN, || frame_probe::probe(&[]))
        }),
        // Focus and composition of two clients: a window with an alpha over
        // another, a click and Super-Tab that switch them, the keys of the
        // window with the focus alone, a tablet's click, the window manager
        // program with a native client and one of the first revision, and
        // the steps of the compositor and of the tablet's driver under
        // -icount.
        job("focus-probe", || focus_probe::probe(&qemu::VIRT)),
        // The LVGL demo with FreeType text in a window of the second
        // revision: its two frames against QEMU's screenshots and the host
        // reference program's CRCs, the evidence of the glyph path, and the
        // steps of the services under -icount.
        job("lvgl-probe", || lvgl::probe(&qemu::VIRT)),
        // The input service on virtio-input: keys from the monitor reach
        // the focus, then its steps under -icount.
        job("input-probe", || input_probe::probe(&qemu::VIRT)),
        // The network service on virtio-net and QEMU's user network: the
        // address by DHCP and by file, 300 pings of the gateway, a restart,
        // then its steps under -icount. A boot named `net-` runs in the
        // group `net` of ci.
        job("net-probe", || net_probe::probe(&qemu::VIRT)),
        // The sockets of the network service from the host: `httpd` of the
        // guest, UDP both ways and the checks of `net-sock`, through the
        // ports QEMU forwards. Also in the group `net`.
        job("net-curl", || net_curl::probe(&qemu::VIRT, false)),
        // A netd that lets go of a closed datagram socket with its datagrams in it: net-curl
        // must miss the requests of ARP that follow. Also in the group `net`.
        job("net-curl break-udp-close", || {
            net_curl::command(&["break-udp-close-drop".to_owned()])
        }),
        // A netd that cuts a long datagram at the first RECV, as before 1 472 bytes: `udp-sizes`
        // of net-sock must fail. Also in the group `net`.
        job("net-curl break-udp-whole", || {
            net_curl::command(&["break-udp-whole".to_owned()])
        }),
        // The live OpenTelemetry export: a collector of the host gets nothing without the file
        // /etc/otel.conf, and then the spans of the guest's IPC calls with the parent links,
        // through a 503 twice; its breaks (a reader that drops records, a sender that does not
        // retry, a program that ignores the file) must each fail. Also in the group `net`.
        job("net-otel-live", otel_live::probe),
        job("net-otel-live breaks", otel_live::breaks),
        // The SSH server (Dropbear) of the image with the network service:
        // logins with a key from the host's `ssh`, the refusals of another
        // key and of long passwords, the command line of the server and the
        // pseudo terminals. Also in the group `net`.
        job("net-ssh", || net_ssh::probe(&qemu::VIRT)),
        // The debugger over SSH.
        job("debug-probe refusals", || debug_part(0)),
        job("debug-probe session", || debug_part(1)),
        job("debug-probe ends", || debug_part(2)),
        job("debug-probe lldb", || debug_part(3)),
        job("debug-probe start", || debug_part(4)),
        // gdb on the serial line of the console.
        job("debug-serial", debug_serial::command),
        // The way out: BusyBox `wget` over HTTP and HTTPS to servers on the
        // host, the lookups of the resolver against name servers in the
        // guest, and the file `/etc/resolv.conf` the service writes.
        job("net-wget", || {
            net_wget::probe(&qemu::VIRT, net_wget::Mode::Normal)
        }),
        // The time from an NTP server of the host: BusyBox `ntpd` leaves a silent or wrong
        // server alone, steps the first time and slews after it with no reading that goes
        // back, and absolute waits keep to the calendar. Also in the group `net`.
        job("net-ntp", net_ntp::first),
        job("net-ntp far", net_ntp::far),
        job("net-ntp rest", net_ntp::rest),
        job("net-ntp frequency", net_ntp::frequency),
        // The publication of the time page with 5 ms in the middle: no reading goes back with
        // the check of the counter, and one must without it.
        job("net-ntp breaks", net_ntp::server_breaks),
        job("net-ntp publication breaks", net_ntp::publication_breaks),
        job("net-ntp sleep breaks", net_ntp::sleep_breaks),
        // The boot script of EC2: the key of the instance from a fake of the metadata
        // service (IMDSv2) on the host, written for the SSH server. Also in the group `net`.
        job("net-ec2-key", || net_ec2_key::probe(&qemu::VIRT)),
        job("net-cwrelay off", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[0])
        }),
        job("net-cwrelay on", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[1])
        }),
        job("net-cwrelay slow", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[2])
        }),
        job("net-cwrelay restart", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[3])
        }),
        job("net-cwrelay traced", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[4])
        }),
        job("net-cwrelay first", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[5])
        }),
        job("net-cwrelay metrics", || {
            cwrelay_guest::part(&qemu::VIRT, cwrelay_guest::PARTS[6])
        }),
        // The network service walks its connections when STATS is asked and at no other time;
        // the break walks them unasked. Both also in the group `net`.
        job("net-census", || net_probe::net_census(&[])),
        job("net-census break", || {
            net_probe::net_census(&["break".to_owned()])
        }),
        job("net-census counted-early", || {
            net_probe::net_census(&["counted-early".to_owned()])
        }),
        // The VPN service `wgd` with a user-space peer of `lib/wg` (no root): the exchange over UDP
        // and ICMP, the kill, generation 2 with a new key and the exchange again, and the
        // snapshot that refuses a write. Its break (a snapshot that may be written) must stop the
        // tunnel. Also in the group `net`.
        job("net-wgd", || net_probe::net_wgd(&[])),
        job("net-wgd break", || {
            net_probe::net_wgd(&["break".to_owned()])
        }),
        // The network service that lets the session of `wgd` use every method: the probe of the
        // session in `wgd` must report it.
        job("net-wgd break-methods", || {
            net_probe::net_wgd(&["break-methods".to_owned()])
        }),
        // init gives every instance of `wgd` a fresh key: generation 2 must show another key
        // than generation 1 and the probe must fail on it. Not in the group `net` (full).
        job("vpn-key break", || {
            net_probe::net_wgd(&["break-key".to_owned()])
        }),
        // The boot data of the VPN image from a fake metadata service on the host: a slow start,
        // 404, 401, 16 KiB and one byte more, a cut connection, a restart of the network service
        // inside the window, and a silent service for the whole window with another service
        // restarted meanwhile; no request after the answer or the deadline. Its break keeps the
        // latch of the network service open. Also in the group `net`.
        job("net-vpn-data a", || {
            vpn_boot_data::command(&[
                "ok".to_owned(),
                "slow".to_owned(),
                "nodata".to_owned(),
                "denied".to_owned(),
            ])
        }),
        job("net-vpn-data b", || {
            vpn_boot_data::command(&["big".to_owned(), "over".to_owned(), "cut".to_owned()])
        }),
        job("vpn-data c", || {
            vpn_boot_data::command(&["restart".to_owned(), "silent".to_owned(), "hang".to_owned()])
        }),
        // The network service hangs inside its first call; with init's old order (the kill
        // waits behind the worker's call) the probe must fail.
        job("vpn-data break kill", || {
            vpn_boot_data::command(&["break-kill".to_owned()])
        }),
        job("net-vpn-data break", || {
            vpn_boot_data::command(&["break".to_owned()])
        }),
        // The first handshake of the peer goes out with the ready line: the answer to JOIN says
        // the membership is in force (#1198). Its break answers a JOIN at once while the switch
        // applies it late: the handshake finds no member and gets a port unreachable.
        job("net-wgd ready", || {
            net_probe::net_wgd(&["ready".to_owned()])
        }),
        job("net-wgd break-join", || {
            net_probe::net_wgd(&["break-join".to_owned()])
        }),
        // The idle `wgd` under -icount for 120 s of guest time: the budget of the data path does
        // not run out. Its break adds a scan of 400 us to the pass of every 100 ms.
        // A burst of 48 frames through the tunnel under -icount: the sending ring of `wgd`
        // refuses at most 3 % of them. Its break gives the ring 64 places.
        job("wgd-burst", || net_probe::wgd_burst(&[])),
        job("wgd-burst break", || {
            net_probe::wgd_burst(&["break".to_owned()])
        }),
        job("wgd-idle", || net_probe::wgd_idle(&[])),
        job("wgd-idle break", || {
            net_probe::wgd_idle(&["break".to_owned()])
        }),
        // The try-out image of EC2 on QEMU: its page on 80, 443 and 8080, a login, `pkg search`
        // and the image check. Also in the group `net`.
        job("net-try", || net_try::probe(&qemu::VIRT_2G)),
        // The same image with the network service that faults on `fast-echo 7 --crash`: twice, the
        // servers (nginx, nginx-fast, Dropbear) end with the rule of the library and their
        // loops start them again on the new instance (#757). Also in the group `net`; its
        // breaks run in the group `nightly-breaks`.
        job("net-try restart", || net_restart::command(&[])),
        // The same image over a data volume that is walked after a stop that was not clean and
        // has no home of `user`: the home is made after the walk and the key lets `user` in.
        job("net-try walk", || net_try::command(&["walk".to_owned()])),
        // Logins beside a busy loop on one CPU: the layer service lends its threads the level of
        // the orders it posts (stafeto#1754).
        job("net-try beside", || {
            net_try::command(&["beside".to_owned()])
        }),
        job("net-try beside break", || {
            net_try::command(&["beside".to_owned(), "break".to_owned()])
        }),
        // The stamps of a start of that image through the EFI loader, to the first command over
        // SSH: a phase of the boot timeline that is missing fails it (docs/boot-timeline.md).
        job("net-boot-timeline", || boot_timeline_run::command(&[])),
        // The ordinary account: doas, the set-user-ID su and passwd, the account tools, the
        // refusal of the console to an ordinary account. Its reboot cases (`users persist`) are
        // run by the job `net-try`.
        job("users", || users::probe(&qemu::VIRT)),
        // `reboot` and `poweroff` of BusyBox, and the planted service that lets any user stop.
        job("reboot", || reboot::run(&[])),
        job("reboot break", || reboot::run(&["break".to_string()])),
        // TLS: curl and `openssl s_client` of the guest against two
        // `openssl s_server` of the host, the certificate checked both ways.
        job("net-tls", || {
            net_tls::probe(&qemu::VIRT, net_tls::Mode::Normal)
        }),
        // The descriptors and sockets of a process that serves many: 1 024
        // descriptors, 1 000 sockets, a fork and an exec with many of them.
        // Also in the group `net`.
        job("posix-net", || posix_net::probe(&qemu::VIRT, false)),
        // The same checks under -icount on the image of netd and the pipe service that count their
        // steps (the probe build, which the check `epoll-zero-held` needs): the steps are judged.
        // Also in the group `net`.
        job("posix-net steps", || posix_net::probe(&qemu::VIRT, true)),
        // Many waits with late answers on two CPUs: none fails with EAGAIN.
        job("posix-net wait-churn smp 2", posix_net::wait_churn_smp),
        job("posix-net boundaries", || {
            posix_net::command(&["boundaries".to_owned()])
        }),
        job("posix-net instances smp 2", posix_net::instances_smp),
        // The TCP/IP stack of FreeBSD 15 (F-Stack) in a process, on its own
        // loopback: 16 MiB, 1 000 connections, its clock. Also in the group
        // `net`.
        job("fstack-probe", || fstack_probe::probe(&qemu::VIRT, false)),
        // The second network device in the hands of a program: the claim,
        // the bypass ring, the echo of UDP, the refusals, and the device
        // back after the owner's death. Also in the group `net`.
        job("fast-probe", || fast_probe::probe(&qemu::VIRT, false)),
        // The same with an owner that waits without a second look at its
        // queue: the probe must report the datagram it left there.
        job("fast-probe break-look", fast_probe::break_look),
        // The stack of F-Stack on the second network device: the echo of UDP
        // and a page of TCP through the forwarded ports, the frames to the
        // service through the bypass ring, the copies below the threshold
        // of free buffers. Also in the group `net`.
        job("fstack-device", || fstack_device::probe(&qemu::VIRT, false)),
        // The same with the network service built for the probe: it ends
        // by CRASH while the program owns the device, which sees it and
        // leaves, and a new owner gets the device from the new service.
        // Also in the group `net`.
        job("fast-probe-crash", || fast_probe::crash(&[])),
        // The sockets of the POSIX layer over the stack in a process: a
        // program that makes plain sockets and epoll, the calls on the
        // stack's loopback, the refusals, the echo and the page through the
        // forwarded ports, the idle loop's wake on the device's interrupt.
        // Also in the group `net`.
        job("fast-layer", || fast_layer::probe(&qemu::VIRT)),
        // nginx on the stack in its own process, on the second device: the
        // pages over HTTP and HTTPS through the forwarded ports, the wake of
        // the idle loop, a reload under load, a worker killed, the quit under
        // a download and with connections in rest, the worker under nobody.
        // Also in the group `net`.
        job("fast-nginx", || {
            fast_nginx::probe(&qemu::VIRT, fast_nginx::Kind::Plain)
        }),
        // The same image with the network service built to fault: the service
        // ends under a stream of requests, the worker leaves with status 75 and
        // the main process ends at the fork of another.
        job("fast-nginx-crash", || {
            fast_nginx::probe(&qemu::VIRT, fast_nginx::Kind::Crash)
        }),
        // The start, the first pages and a worker killed, under -icount with
        // the network service counting its steps: none passes 0.9 of term B.
        job("fast-nginx-steps", || {
            fast_nginx::probe(&qemu::VIRT, fast_nginx::Kind::Steps)
        }),
        // nginx serves a page of 4,188 bytes from the data volume at 600 us a read of the disk: after
        // the warm-up fewer than 0.01 reads of the disk for a request (the cache of file data blocks
        // of the data file service), the same page from the RAM files as the row of reference. With
        // the service built to leave the cache unused the probe must see 2 or more reads a request.
        job("nginx-probe cache", || nginx_cache::command(&[])),
        job("nginx-probe cache break", || {
            nginx_cache::command(&["break".to_owned()])
        }),
        // nginx on the stack at 10 000 connections on a quota of 128 MiB
        // (the grant of the process service), the memory per connection,
        // a worker killed (the place of the grant comes back), and the quota
        // ending: connections refused, the worker alive.
        job("fast-scale", || fast_scale::stages(&qemu::VIRT_1G)),
        job("fast-scale limit", || fast_scale::limit(&qemu::VIRT_1G)),
        // nginx on the stack as a consumer of the network service's switch: four workers
        // under nobody and httpd on one address, the guest's own turn to the shared address,
        // a worker killed under a stream of new connections, the wake after rest, the steps
        // of the switch, and the refusals of the checks on the ring. Also in the group `net`.
        job("fast-switch", || {
            fast_switch::probe(fast_switch::Scenario::Plain)
        }),
        job("fast-switch-kill", || {
            fast_switch::probe(fast_switch::Scenario::Kill)
        }),
        job("fast-switch-idle", || {
            fast_switch::probe(fast_switch::Scenario::Idle)
        }),
        job("fast-switch-steps", || {
            fast_switch::probe(fast_switch::Scenario::Steps)
        }),
        // Three consumers keep their rings full while the probe samples the stack: the switch, a
        // level above the stack and the services on its CPU, holds a kernel time budget, so that
        // they run (the stack answers, init's watchdog kills nothing).
        job("fast-switch-saturate", || {
            fast_switch::probe(fast_switch::Scenario::Saturate)
        }),
        // Datagrams from the host keep the network service busy on its one CPU under -icount: a
        // loop below the switch keeps at least a fifth of its rate in every window of 10 ms.
        job("fast-switch-share", || {
            fast_switch::probe(fast_switch::Scenario::Share)
        }),
        job("switch-probe", || {
            fast_switch::probe(fast_switch::Scenario::Frames)
        }),
        // A switch that holds a consumer's ring: the layer's count of the refused frames with
        // data against the stack's count of segments sent again, and its deliberate break.
        job("fast-switch-txfull", || {
            fast_switch::probe(fast_switch::Scenario::TxFull)
        }),
        job("fast-switch-txfull break", fast_switch::txfull_break),
        // The rest gate of `switch-response one` names an overrun outside a renewal's window, in
        // the quiet phase and in the one after the loads.
        job("switch-response break-rest-load quiet", || {
            switch_response::rest_load_break(switch_response::Rest::Quiet)
        }),
        job("switch-response break-rest-load control", || {
            switch_response::rest_load_break(switch_response::Rest::Control)
        }),
        // The rest gate names the work of a renewal's window when it passes its bound.
        job("switch-response break-renewal quiet", || {
            switch_response::renewal_break(switch_response::Rest::Quiet)
        }),
        job("switch-response break-renewal control", || {
            switch_response::renewal_break(switch_response::Rest::Control)
        }),
    ];
    // Each break of `layer-steps` is a job of its own (`layer-steps break one-step`, ...): the six
    // boots take about 22 minutes on a host and 55 on a runner of the CI, so a single job would
    // keep its group beyond the limit of an hour.
    for (feature, _) in layer_steps::BREAKS {
        let short = feature.trim_start_matches("break-layerd-");
        list.push(job(&format!("layer-steps break {short}"), move || {
            layer_steps::breaks(&qemu::VIRT, Some(feature))
        }));
    } // The breaks of the data file service that the gate of the reads of a step catches.
    for feature in layer_steps::DATAFS_BREAKS {
        let short = feature.trim_start_matches("break-datafs-");
        list.push(job(
            &format!("layer-steps break datafs-{short}"),
            move || layer_steps::datafs_breaks(&qemu::VIRT, Some(feature)),
        ));
    }
    // The layer service under three busy loops on two CPUs under MTTCG, against its own quiet
    // phase (stafeto#829). Its four faults are `cargo xtask layer-load breaks`, kept for the
    // probe workflow and the nightly run.
    list.push(job("layer-load", layer_load::probe));
    // Each break of the walking probe is a job of its own: a boot and its build each, about eleven
    // minutes of a runner in a row.
    for feature in layer_posix::walking_break_features() {
        let short = feature.trim_start_matches("break-");
        list.push(job(&format!("layer-steps walk break {short}"), move || {
            layer_posix::walking_breaks(&qemu::VIRT, Some(feature))
        }));
    }
    // os-test (a boot a suite) within its time budget; its passing tests
    // (tests/os-test/pass.txt) still pass (`ostest::finish`). Its boots
    // come after `ls`.
    let at = list
        .iter()
        .position(|j| j.name() == "ls")
        .map_or(0, |i| i + 1);
    list.splice(at..at, os_test);
    list
}

fn host_tests() -> Result<(), String> {
    // The tests of lib/dynlink read the real libc.so and the programs of
    // its probe: here their absence is a failure, not a skip.
    libc_so()?;
    wcet::start_stack()?;
    for script in [
        "tools/test_os_test_build.py",
        "tools/test_open_posix_build.py",
        "tools/test_os_test_headers.py",
        "tools/test_ca_bundle.py",
        "tools/test_build_freetype.py",
        "tools/test_build_libcxx.py",
        "tools/test_build_mesa.py",
        "tools/test_build_deqp.py",
        "tools/test_build_deqp_reference.py",
        "tools/test_build_lvgl.py",
        "tools/test_build_libffi.py",
        "tools/test_build_wayland.py",
        "tools/test_build_xkbcommon.py",
        "tools/test_build_weston.py",
        "tools/test_lvgl_port.py",
        "tools/test_desk_port.py",
        "tools/test_build_libc_so.py",
        "tools/test_pkg_source.py",
        "tools/test_pkg_mirror.py",
        "tools/test_dist.py",
        "tools/test_pages.py",
        "tools/test_nginx_answer.py",
        "tools/test_linux_guest.py",
        "tools/test_otlp_receiver.py",
        "tools/test_ntpd_limits.py",
        "tools/test_netfetch.py",
        "tools/test_cport_fetch.py",
        "tools/test_buildlog.py",
    ] {
        run_cmd(
            Command::new("python3")
                .env(
                    "STAFETO_XTASK",
                    std::env::current_exe().map_err(|e| e.to_string())?,
                )
                .arg(root().join(script)),
        )?;
    }
    // The tables of the Raspberry Pi 5 are behind features of init, which the run of the
    // workspace leaves out: the quotas of the release's table are held against the board here.
    run_cmd(cargo().args([
        "test",
        "--package",
        "init",
        "--lib",
        "--features",
        "table-pi5,pi5-shell-net",
    ]))?;
    // The tables of the debug image of EC2 (`aws image --otel`) have a record more.
    run_cmd(cargo().args([
        "test",
        "--package",
        "init",
        "--lib",
        "--features",
        "table-aws,aws-otel",
        "the_debug_tables",
    ]))?;
    // The table of the image of the counters of `OBJ` (`aws image --obj-watch`).
    run_cmd(cargo().args([
        "test",
        "--package",
        "init",
        "--lib",
        "--features",
        "table-aws,layered-root,obj-watch",
        "the_obj_watch_table",
    ]))?;
    run_cmd(cargo().env("STAFETO_REQUIRE_LIBC_SO", "1").args([
        "test",
        "--package",
        "otlp",
        "--package",
        "otlp-metrics",
        "--package",
        "gdbproto",
        "--package",
        "traced",
        "--package",
        "abi",
        "--package",
        "bootimg",
        "--package",
        "pkgfmt",
        "--package",
        "dynlink",
        "--package",
        "ext4ro",
        "--package",
        "posix-path",
        "--package",
        "posix-fd",
        "--package",
        "posix-fs",
        "--package",
        "posix-change",
        "--package",
        "posix-types",
        "--package",
        "posix-heap",
        "--package",
        "posix-map",
        "--package",
        "posix-order",
        "--package",
        "posix-request",
        "--package",
        "posix-time",
        "--package",
        "posix-timerfd",
        "--package",
        "posix-signals",
        "--package",
        "posix-signal-queue",
        "--package",
        "entries",
        "--package",
        "elfcore",
        "--package",
        "console-line",
        "--package",
        "rtc",
        "--package",
        "boot-ladder",
        "--package",
        "levels",
        "--package",
        "posix-credentials",
        "--package",
        "proto-process",
        "--package",
        "proto-loader",
        "--package",
        "posix-process-service",
        "--package",
        "init",
        "--package",
        "kboot",
        "--package",
        "kcore",
        "--package",
        "proto-init",
        "--package",
        "proto-fs",
        "--package",
        "proto-uart",
        "--package",
        "proto-wire",
        "--package",
        "proto-clock",
        "--package",
        "proto-pipe",
        "--package",
        "pipe",
        "--package",
        "pkg",
        "--package",
        "gdbstub",
        "--package",
        "debug-target",
        "--package",
        "layer",
        "--package",
        "shell",
        "--package",
        "ramfs",
        "--package",
        "uart",
        "--package",
        "virtio-console",
        "--package",
        "xtask",
        "--package",
        "proto-tty",
        "--package",
        "tty",
        "--package",
        "virtio-pci",
        "--package",
        "pci",
        "--package",
        "ena",
        "--package",
        "nvme",
        "--package",
        "gpt",
        "--package",
        "sd-window",
        "--package",
        "sdhci",
        "--package",
        "sd-blk",
        "--package",
        "proto-entropy",
        "--package",
        "virtio-rng",
        "--package",
        "posix-random",
        "--package",
        "entropy",
        "--package",
        "proto-gpu",
        "--package",
        "wfd",
        "--package",
        "wfc",
        "--package",
        "proto-comp",
        "--package",
        "virtio-mmio",
        "--package",
        "virtio-gpu",
        "--package",
        "compositor",
        "--package",
        "wm",
        "--package",
        "frame-load",
        "--package",
        "proto-input",
        "--package",
        "virtio-input",
        "--package",
        "proto-net",
        "--package",
        "proto-blk",
        "--package",
        "proto-pkg",
        "--package",
        "virtio-blk",
        "--package",
        "pkgd",
        "--package",
        "layerd",
        "--package",
        "netd",
        "--package",
        "neighbour-learn",
        // The driver library with the functions of the C program that owns
        // the second network device.
        "--package",
        "virtio-net",
        "--features",
        "virtio-net/ffi",
    ]))?;
    // The tests of the runtime library: its manifest sets `test = false` for the library, so
    // only an explicit `--lib` runs them, and the feature keeps its panic handler off the host.
    run_cmd(cargo().args([
        "test",
        "--package",
        "rt",
        "--features",
        "host-tests",
        "--lib",
    ]))
}

/// A normal build boots on machine `m`, prints its report (boot_report)
/// with the line of the GIC, `gic`, and init's entry point from the boot
/// image, and starts init, which checks its table and starts the UART
/// driver and the shell, which connects to it and says so: xtask stops
/// QEMU on SHELL_CONNECTED, with no panic before it
/// (qemu::expect_stopped_on). Gives the timer's frequency. On VIRT_EL2
/// and VIRT_EL2_V3 the kernel is entered at EL2, as the PinePhone's loader
/// does: head.S must drop to EL1, and with a GICv3 open its system
/// registers to EL1 first. The image also carries none of the kernel's own
/// tests (spec 3.4): `no_test_symbols` checks it here so every normal
/// build, the one that ships included, is covered.
fn boot_smoke(m: &qemu::Machine, gic: &str) -> Result<u64, String> {
    let a = build(Variant::Normal)?;
    no_test_symbols(&a.elf)?;
    let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    let entry = init_entry(&a.boot_image)?;
    qemu::expect_marker(&o, &format!("init       entry {entry:#x},"))?;
    let size = std::fs::metadata(&a.boot_image)
        .map_err(|e| format!("{}: {e}", a.boot_image.display()))?
        .len();
    let hz = boot_report(&o.lines, m, size, gic)?;
    measure::record(m, &o.lines);
    Ok(hz)
}

/// `cargo xtask probe NAME...`: the boots of `ci` with these names, as
/// `cargo xtask ci --list-groups` lists them with `--names`, and nothing
/// else; what a change to one probe needs, built first.
fn probes(names: &[String]) -> Result<(), String> {
    let list: Vec<jobs::Job> = boot_jobs(Vec::new())
        .into_iter()
        .filter(|j| names.iter().any(|n| n == j.name()))
        .collect();
    if list.len() != names.len() || names.is_empty() {
        return Err(format!(
            "usage: cargo xtask probe NAME...; names of boots: {:?}",
            boot_jobs(Vec::new())
                .iter()
                .map(|j| j.name().to_owned())
                .collect::<Vec<_>>()
        ));
    }
    relibc()?;
    busybox_build()?;
    jobs::run_all(list, 1)
}

/// `cargo xtask smp-boot`: the order check of the start and the SGIs in the
/// built kernel, then the SMP boots of `ci` on the four TCG machines.
fn smp_boots() -> Result<(), String> {
    disasm::smp_order(&build(Variant::Normal)?.elf, &llvm_tool("llvm-objdump")?)?;
    for (m, gic) in [
        (&qemu::VIRT, GIC_V2_LINE),
        (&qemu::VIRT_V3, GIC_V3_LINE),
        (&qemu::VIRT_EL2, GIC_V2_LINE),
        (&qemu::VIRT_EL2_V3, GIC_V3_LINE),
    ] {
        smp_boot(m, gic)?;
        println!("smp boot on {}: ok", m.name);
    }
    Ok(())
}

/// `cargo xtask smp-hvf`: the SMP boot on the two HVF machines.
fn smp_hvf() -> Result<(), String> {
    if let Err(why) = hvf_host() {
        println!(
            "smp-hvf: skipped: needs macOS on Apple Silicon with the Hypervisor framework ({why})"
        );
        return Ok(());
    }
    for (m, gic) in [(&qemu::HVF_V3, GIC_V3_LINE), (&qemu::HVF_V2, GIC_V2_LINE)] {
        smp_boot(m, gic)?;
        println!("smp boot on {}: ok", m.name);
    }
    Ok(())
}

/// The CPUs of the SMP boots (`smp_boot`).
const SMP_CPUS: usize = 4;

/// The boot on machine `m` with `-smp 4` (SMP stage 2): the kernel starts
/// every CPU through PSCI, each CPU reports its MPIDR, the exception
/// level it runs at and that its own timer fired at its deadline, the
/// probe of the SGIs finds every ping of each pair answered, and then
/// the system comes up on CPU 0 as before.
fn smp_boot(m: &qemu::Machine, gic: &str) -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    let size = std::fs::metadata(&a.boot_image)
        .map_err(|e| format!("{}: {e}", a.boot_image.display()))?
        .len();
    boot_report(&o.lines, m, size, gic)?;
    smp_report(&o.lines, SMP_CPUS)
}

/// The lines of a boot with `cpus` CPUs about them: `cpu N      MPIDR
/// 0x.. EL1 timer ok` for each, the number N the CPU's Aff0, and the
/// line of the SGI probe after them.
fn smp_report(lines: &[String], cpus: usize) -> Result<(), String> {
    let mut last = 0;
    for n in 0..cpus {
        let prefix = format!("cpu {n}      MPIDR ");
        let at = lines
            .iter()
            .position(|l| l.starts_with(&prefix))
            .ok_or_else(|| format!("the boot report has no line of CPU {n}"))?;
        let rest = lines[at][prefix.len()..]
            .strip_suffix(" EL1 timer ok")
            .ok_or_else(|| {
                format!(
                    "CPU {n} does not report EL1 and a timer that fired: {:?}",
                    lines[at]
                )
            })?;
        let mpidr = rest
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .ok_or_else(|| format!("CPU {n}: no MPIDR in {:?}", lines[at]))?;
        if mpidr & 0xff != n as u64 {
            return Err(format!("CPU {n} reports the MPIDR {mpidr:#x}"));
        }
        last = last.max(at);
    }
    let probe = format!(
        "sgi        {cpus} CPUs, all {} pairs: ping and pong ok",
        cpus * (cpus - 1)
    );
    let sgi = match lines.iter().position(|l| *l == probe) {
        Some(at) if at > last => at,
        Some(_) => return Err("the SGI probe is reported before the CPUs".into()),
        None => return Err(format!("the boot report has no line {probe:?}")),
    };
    // The probe of the lock OBJ: every CPU's sections added to a plain word,
    // and all of them came out whole. Each CPU takes one at least and 2,000 at
    // most: the probe ends early where the host has too few cores for it.
    let lock = format!("obj        {cpus} CPUs, ");
    let whole = |l: &String| {
        l.strip_prefix(&lock)
            .and_then(|l| l.split_once(" sections: exclusion ok, longest wait "))
            .and_then(|(n, _)| n.parse::<usize>().ok())
            .is_some_and(|n| (cpus..=2_000 * cpus).contains(&n))
    };
    let at = match lines.iter().position(whole) {
        Some(at) if at > sgi => at,
        Some(_) => return Err("the lock probe is reported before the SGI probe".into()),
        None => return Err(format!("the boot report has no line {lock:?}")),
    };
    // The probe of the period of reclamation: an object retired by CPU 0 is
    // freed once every CPU passed a quiescent point.
    let qsbr = format!("qsbr       {cpus} CPUs: a period ended after ");
    match lines.iter().position(|l| l.starts_with(&qsbr)) {
        Some(q) if q > at => Ok(()),
        Some(_) => Err("the period probe is reported before the lock probe".into()),
        None => Err(format!("the boot report has no line {qsbr:?}")),
    }
}

/// Whether `l` is the kernel's first line, `stafeto <version> booting`,
/// which it says before it read the device tree and knew its port: it
/// waits in the kernel log until the port is known, and goes out then
/// (spec 3.2).
fn is_booting(l: &str) -> bool {
    l.strip_prefix("stafeto ")
        .and_then(|l| l.strip_suffix(" booting"))
        .is_some_and(|v| !v.is_empty() && !v.contains(' '))
}

/// The kernel's boot report (spec 3.3) on machine `m` with a boot image of
/// `boot_image` bytes and the line of the GIC `gic`: `is_booting` once, before
/// the line of `m`'s RAM at VIRT_RAM; the lines of the boot image, the
/// GIC, `m`'s PSCI conduit, the timer and `boot complete`, each whole.
/// Gives the timer's frequency, which depends on the host.
fn boot_report(
    lines: &[String],
    m: &qemu::Machine,
    boot_image: u64,
    gic: &str,
) -> Result<u64, String> {
    let memory = format!("memory     {VIRT_RAM:#x}..{:#x}", VIRT_RAM + m.ram());
    let booting: Vec<usize> = (0..lines.len())
        .filter(|&i| is_booting(&lines[i]))
        .collect();
    let first_memory = lines.iter().position(|l| l.starts_with("memory     "));
    if booting.len() != 1 || first_memory.is_some_and(|m| m < booting[0]) {
        return Err(
            "the boot report has not one line `stafeto <version> booting` before its memory".into(),
        );
    }
    let psci = format!("psci       {}", m.psci());
    for line in [memory.as_str(), gic, psci.as_str(), "boot complete"] {
        if !lines.iter().any(|l| l == line) {
            return Err(format!("the boot report has no line {line:?}"));
        }
    }
    let hex = |s: &str| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok();
    let image = lines.iter().find_map(|l| {
        let (start, end) = l.strip_prefix("boot image ")?.split_once("..")?;
        hex(end)?.checked_sub(hex(start)?)
    });
    if image != Some(boot_image) {
        return Err(format!(
            "the boot report has no line of a boot image of {boot_image} bytes"
        ));
    }
    lines
        .iter()
        .find_map(|l| {
            l.strip_prefix("timer      ")?
                .strip_suffix(" Hz")?
                .parse()
                .ok()
        })
        .filter(|&hz| hz > 0)
        .ok_or_else(|| "the boot report has no line `timer N Hz`".into())
}

/// With 2 GiB of RAM the second GiB is not mapped at boot: the allocator
/// must receive it after the kernel page tables map all RAM. The boot
/// goes on to the shell (SHELL_CONNECTED).
fn two_gib_boot() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let mut cmd = qemu::command(&qemu::VIRT_2G, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    let free =
        qemu::number_after(&o.lines, "frames ").ok_or("the kernel printed no frames line")?;
    if free < 1900 {
        return Err(format!("only {free} MiB of frames free with 2 GiB of RAM"));
    }
    Ok(())
}

/// Spec 13.5, 13.6, 14, 15.2: the normal build on machine `m` with a pipe
/// on the console's input (qemu::Run): the UART driver's line, the
/// shell's line and its prompt; `help` gives HELP_LINES; `echo hello
/// stafeto` comes back as its echo, the line typed, then the line `hello
/// stafeto` after it; `uptime` gives seconds with milliseconds; `ps`
/// gives its header whole and the rows of init, uart and shell, running
/// at their levels, uart and shell never failed or restarted and with the
/// limits of their records (ps_row); `mem` their pages, a total where a
/// child's quota counts by what the child uses (spec 7.5), and the
/// kernel's line; `bench` its line with its five numbers (bench_numbers),
/// which fail nothing by their values (spec 15.3); a prompt after each
/// answer. A line of TYPED_AHEAD bytes typed while `bench` runs, past the
/// driver's ring of input, comes back as its first 128 bytes (spec 13.5,
/// 13.6), and init's SERVICES_STARTED, which reaches the log after the
/// driver's first read and only its timer shows, comes before the crash; the driver's mark `uart:
/// serve runs under its budget` is on the console before the burst.
/// Then `crash uart`: the driver restarts and the shell connects
/// again (crash_uart); `ps` shows uart running at 56/56, failed and
/// restarted once, and the shell running, never failed or restarted;
/// `echo after the crash` comes back; and
/// a_broken_driver_gives_the_port_back. The run has no KERNEL PANIC line.
fn console_dialog(m: &qemu::Machine) -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = dialog(&mut run);
    let o = run.stop();
    symbolize::backtrace(&o.lines, &a.elf);
    let bench = talked.map_err(|e| format!("console dialog on {}: {e}", m.name))?;
    if let Some(panic) = o.lines.iter().find(|l| l.contains("KERNEL PANIC")) {
        return Err(format!("console dialog on {}: {panic}", m.name));
    }
    println!("console dialog on {}: ok; {bench}", m.name);
    Ok(())
}

fn trace_dialog(m: &qemu::Machine) -> Result<(), String> {
    let a = build(Variant::TraceNormal)?;
    let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let talked = (|| {
        run.expect_line(
            SHELL_CONNECTED,
            |line| line == SHELL_CONNECTED,
            BOOT_TIMEOUT,
        )?;
        run.expect(PROMPT, DIALOG_STEP)?;
        run.send("trace")?;
        run.expect_line(
            "trace event",
            |line| {
                line.starts_with("trace: ")
                    && (line.contains(" syscall ")
                        || line.contains(" switch ")
                        || line.contains(" interrupt "))
            },
            DIALOG_STEP,
        )?;
        run.expect(PROMPT, DIALOG_STEP).map(|_| ())
    })();
    let o = run.stop();
    symbolize::backtrace(&o.lines, &a.elf);
    talked.map_err(|e| format!("trace dialog on {}: {e}", m.name))?;
    if o.lines.iter().any(|line| line.contains("KERNEL PANIC")) {
        return Err(format!("trace dialog on {} panicked", m.name));
    }
    println!("trace dialog on {}: ok", m.name);
    Ok(())
}

/// The steps of `console_dialog`, each after the one before it; gives
/// the line of `bench`.
fn dialog(run: &mut qemu::Run) -> Result<String, String> {
    let whole = |line: &'static str| move |l: &str| l == line;
    run.expect_line(UART_LINE, whole(UART_LINE), BOOT_TIMEOUT)?;
    run.expect_line(SHELL_CONNECTED, whole(SHELL_CONNECTED), DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("help")?;
    for line in HELP_LINES {
        run.expect_line(line, whole(line), DIALOG_STEP)?;
    }
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("echo hello stafeto")?;
    run.expect("echo hello stafeto\r\n", DIALOG_STEP)?;
    run.expect_line("hello stafeto", whole("hello stafeto"), DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("uptime")?;
    run.expect_line("the uptime", is_uptime, DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("ps")?;
    run.expect_line(PS_HEADER, whole(PS_HEADER), DIALOG_STEP)?;
    // The records of the table that ships: running, never failed, with
    // the levels, handle limit and quota of their records.
    for (name, levels, limit) in [
        ("init", "63/63", ""),
        ("uart", "56/56", "32"),
        ("shell", "30/30", "32"),
    ] {
        let row = |l: &str| {
            ps_row(l, name).is_some_and(|c| {
                c[1..3] == ["running", levels]
                    && (limit.is_empty()
                        || (c[3..5] == ["0", "0"]
                            && c[5].rsplit('/').next() == Some(limit)
                            && c[6].rsplit('/').next() == Some(limit)))
            })
        };
        run.expect_line(&format!("the row of {name} in ps"), row, DIALOG_STEP)?;
    }
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("mem")?;
    let mut rows = Vec::new();
    for name in ["init", "uart", "shell"] {
        let row = run.expect_line(
            &format!("the row of {name} in mem"),
            |l| mem_row(l, name).is_some(),
            DIALOG_STEP,
        )?;
        rows.push(mem_row(&row, name).unwrap_or_default());
    }
    // A child's quota counts whole in what init uses (spec 7.5).
    let unused: u64 = rows[1..]
        .iter()
        .map(|(used, quota)| quota.saturating_sub(*used))
        .sum();
    let sum = (rows[0].0.saturating_sub(unused), rows[0].1);
    let total = |l: &str| mem_row(l, "total") == Some(sum);
    run.expect_line(&format!("a total of {sum:?} in mem"), total, DIALOG_STEP)?;
    let kernel = "kernel: # frames free, # pages in pools; init: # pages of quota free";
    run.expect_line(kernel, |l| numbers(l, kernel).is_some(), DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("bench")?;
    // Typed while bench keeps the shell busy: more than the driver's ring
    // of input holds, which masks input until the shell reads again.
    run.send(&format!("echo {}", "a".repeat(TYPED_AHEAD)))?;
    let line = run.expect_line(
        "the line of bench",
        |l| bench_numbers(l).is_some(),
        DIALOG_STEP,
    )?;
    run.expect(PROMPT, DIALOG_STEP)?;
    let kept = "a".repeat(128 - "echo ".len());
    run.expect_line("the line typed ahead", |l| l == kept, DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    // A burst of the kernel log, written while the driver is idle: every
    // line comes, in order, with no mark of records lost.
    log_burst(run)?;
    // Init writes its line into the kernel log once the shell started,
    // after the driver's first read: only the driver's timer shows it.
    run.expect_seen(SERVICES_STARTED, DIALOG_STEP)?;
    crash_uart(run, CRASH_DECISIONS[0])?;
    run.send("ps")?;
    // The driver failed and restarted once; connecting again restarted
    // no shell.
    for (name, levels, counts) in [
        ("uart", "56/56", ["1", "1"]),
        ("shell", "30/30", ["0", "0"]),
    ] {
        let row = |l: &str| {
            ps_row(l, name).is_some_and(|c| c[1..3] == ["running", levels] && c[3..5] == counts)
        };
        let what = format!(
            "the row of {name} in ps with fails and restarts {} {}",
            counts[0], counts[1]
        );
        run.expect_line(&what, row, DIALOG_STEP)?;
    }
    run.expect(PROMPT, DIALOG_STEP)?;
    run.send("echo after the crash")?;
    run.expect("echo after the crash\r\n", DIALOG_STEP)?;
    run.expect_line("after the crash", whole("after the crash"), DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    a_broken_driver_gives_the_port_back(run)?;
    Ok(line)
}

/// The lines `logburst` of the shell writes (apps/shell, feature
/// `log-burst`), the same count.
const LOG_BURST: u32 = 150;

/// The line number `n` of `logburst`.
fn burst_line(n: u32) -> String {
    format!("logburst {n:03} {}", "x".repeat(46))
}

/// The mark of a console driver that works under its budget, from its boot (a driver that has run
/// for the length of a dialog has printed it by the burst): `uart:` for the PL011 and the 16550, `virtio-console:`
/// where that driver runs.
fn require_driver_budget_mark(lines: &[String]) -> Result<(), String> {
    const MARKS: [&str; 2] = [
        "uart: serve runs under its budget",
        "virtio-console: serve runs under its budget",
    ];
    if lines.iter().any(|l| MARKS.iter().any(|m| l.ends_with(m))) {
        Ok(())
    } else {
        Err(format!(
            "no line {:?} before the burst: the console driver runs unbudgeted",
            MARKS[0]
        ))
    }
}

/// The step of the console probes that sends `logburst`: the shell writes
/// LOG_BURST lines into the kernel log at 2.5 lines a millisecond, while the
/// driver of the console is idle (and has its ring of 64 records to
/// empty in each period of uart::log::IDLE_NS). All lines come on the
/// console, in order, each once, and no `[kernel log: N records lost]`
/// comes with them (spec 13.5, 16.3). The shell's closing line comes among
/// them, at a turn of the clients. Ends at a prompt with the driver's
/// output empty (`settled`), where a step that kills or restarts the driver
/// can start.
pub(crate) fn log_burst(run: &mut qemu::Run) -> Result<(), String> {
    require_driver_budget_mark(run.lines())?;
    let from = run.lines().len();
    run.send("logburst")?;
    // The shell's closing line is client output and goes out at a client's
    // turn, in the middle of the burst (the log and the clients alternate at
    // a line start): it is waited for before the last line of the burst.
    let done = format!("shell: logburst: {LOG_BURST} lines");
    run.expect_line(&done, |l| l == done, DIALOG_STEP)?;
    let last = burst_line(LOG_BURST - 1);
    run.expect_line("the last line of the burst", |l| l == last, DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    settled(run)?;
    burst_whole(&run.lines()[from..])?;
    // The driver says the largest backlog of the kernel's rings it saw once
    // the backlog is out (a line of the driver's own, which may come a tick
    // after the burst, or from the boot): printed for the record.
    println!("{}", backlog_peak(run.lines()));
    Ok(())
}

/// Waits until the console driver's rings are empty and its output is out,
/// so that the step after a burst starts from an empty ring (a driver that
/// dies with text in its ring loses it, and the line in flight is cut). The
/// driver has put the notice of its backlog into its ring of the log within
/// one idle period (uart::log::IDLE_NS, 20 ms) of the backlog going out;
/// the probe waits a few periods, then sends `echo`: a client line goes
/// after the log text queued before it (at most one batch of log at a line
/// start), so its line and the prompt after it come out behind the notice.
fn settled(run: &mut qemu::Run) -> Result<(), String> {
    std::thread::sleep(Duration::from_millis(100));
    run.send("echo burst settled")?;
    run.expect("echo burst settled\r\n", DIALOG_STEP)?;
    run.expect_line(
        "the line after the burst",
        |l| l == "burst settled",
        DIALOG_STEP,
    )?;
    run.expect(PROMPT, DIALOG_STEP)
}

/// The last line in which a console driver said the largest backlog of the
/// kernel's rings it saw (`log backlog peak N records`), or that it said none.
fn backlog_peak(lines: &[String]) -> String {
    lines
        .iter()
        .rfind(|l| l.contains(": log backlog peak "))
        .map_or_else(
            || "console driver: no backlog above one batch said".to_owned(),
            |l| format!("console driver: {l}"),
        )
}

/// The lines of a burst in `lines`: the LOG_BURST of them, each whole, in
/// order, and no line of records lost.
fn burst_whole(lines: &[String]) -> Result<(), String> {
    if let Some(l) = lines.iter().find(|l| l.contains("[kernel log:")) {
        return Err(format!("the burst lost records: {l}"));
    }
    let want: Vec<String> = (0..LOG_BURST).map(burst_line).collect();
    let got: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("logburst ") && !l.starts_with("logburst:"))
        .collect();
    if got.len() != want.len() || got.iter().zip(&want).any(|(g, w)| *g != w) {
        let missing: Vec<u32> = (0..LOG_BURST)
            .filter(|&n| !lines.contains(&burst_line(n)))
            .collect();
        return Err(format!(
            "{} lines of the burst came, {LOG_BURST} in order expected; missing {missing:?}",
            got.len()
        ));
    }
    Ok(())
}

/// `crash uart` with the driver restarting after init's `decision` (spec
/// 13.5, 13.6, 16.2): the shell says so and connects again, and prompts
/// (crash_lines).
fn crash_uart(run: &mut qemu::Run, decision: &str) -> Result<(), String> {
    let from = run.lines().len();
    run.send("crash uart")?;
    let whole = |l: &str| l == RECONNECTED;
    run.expect_line(RECONNECTED, whole, DIALOG_STEP)?;
    run.expect(PROMPT, DIALOG_STEP)?;
    crash_lines(&run.lines()[from..], decision).map_err(|e| format!("crash uart, {decision}: {e}"))
}

/// The lines from `crash uart` to the prompt after it, when the driver
/// restarts after `decision` (spec 13.6, 16.2): the shell's CRASHING, then
/// the kernel's line of the driver's fault at address 0, which went into
/// the kernel log while the driver's window held the port and which the
/// new instance shows, and init's line of the driver's end with that
/// fault and `decision`, each exactly once, then the new driver's
/// UART_LINE and the shell's RECONNECTED last, in this order. Other lines
/// may come between: records of the log the dead instance did not show.
fn crash_lines(lines: &[String], decision: &str) -> Result<(), String> {
    let fault = |l: &str| driver_fault(l);
    let ended = |l: &str| uart_ended(l, decision);
    let once = |what: &str, wanted: &dyn Fn(&str) -> bool| one_line(lines, what, wanted);
    let steps = [
        once("the shell's crashing", &|l| l == CRASHING)?,
        once("the driver's fault", &fault)?,
        once("uart's end", &|l| l.starts_with(UART_ENDED))?,
        once("the driver's start", &|l| l == UART_LINE)?,
    ];
    if !ended(&lines[steps[2]]) {
        return Err(format!(
            "{:?}: a fault at 0 and {decision:?} expected",
            lines[steps[2]]
        ));
    }
    if !steps.is_sorted() || lines.last().is_none_or(|l| l != RECONNECTED) {
        return Err(format!(
            "{CRASHING:?}, the fault, uart's end, {UART_LINE:?} and {RECONNECTED:?} expected in this order: {lines:?}"
        ));
    }
    Ok(())
}

/// Whether `l` is the kernel's line of the driver's fault at address 0
/// (spec 7.9): DRIVER_FAULT, the syndrome, FAR 0 and the ELR.
fn driver_fault(l: &str) -> bool {
    l.strip_prefix(DRIVER_FAULT)
        .and_then(|l| l.split_once(" FAR=0x0 ELR=0x"))
        .is_some_and(|(esr, elr)| is_hex(esr) && is_hex(elr))
}

/// Whether `l` is init's line of the driver's end by that fault with
/// `decision` (spec 16.2).
fn uart_ended(l: &str, decision: &str) -> bool {
    l.strip_prefix(UART_ENDED)
        .and_then(|l| l.strip_prefix("fault ESR=0x"))
        .and_then(|l| l.strip_suffix(decision)?.strip_suffix("; "))
        .and_then(|l| l.split_once(" FAR=0x0 ELR=0x"))
        .is_some_and(|(esr, elr)| is_hex(esr) && is_hex(elr))
}

/// Whether `s` is one hex digit or more.
fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The place of the one line of `lines` that `wanted` takes, which `what`
/// names in the error when there is none or more.
fn one_line(lines: &[String], what: &str, wanted: &dyn Fn(&str) -> bool) -> Result<usize, String> {
    let at: Vec<usize> = (0..lines.len()).filter(|&i| wanted(&lines[i])).collect();
    match at[..] {
        [i] => Ok(i),
        _ => Err(format!(
            "{} lines of {what}, one expected: {lines:?}",
            at.len()
        )),
    }
}

/// Spec 13.4, 13.6, 16.3: four more `crash uart` in a row, the driver
/// restarting after the second to the fourth pause of CRASH_DECISIONS and
/// the shell connecting again after each (crash_uart); the fifth failure
/// in 60 s marks the driver broken, its window goes, the port is the
/// kernel's again, the shell says BROKEN through debug_write, and init's
/// worker shows what is left of the kernel log: the lines of that last
/// end (broken_lines).
fn a_broken_driver_gives_the_port_back(run: &mut qemu::Run) -> Result<(), String> {
    for decision in &CRASH_DECISIONS[1..4] {
        crash_uart(run, decision)?;
    }
    let from = run.lines().len();
    run.send("crash uart")?;
    let broken = CRASH_DECISIONS[4];
    run.expect_line(BROKEN, |l| l == BROKEN, DIALOG_STEP)
        .and_then(|_| run.expect_line(UART_ENDED, |l| uart_ended(l, broken), DIALOG_STEP))
        .and_then(|_| broken_lines(&run.lines()[from..]))
        .map(drop)
        .map_err(|e| format!("a broken driver: {e}"))
}

/// The lines from the fifth `crash uart` to init's line of the driver's
/// end (spec 13.4, 13.6, 16.3): the shell's CRASHING and BROKEN, then the
/// kernel's line of the driver's fault and init's line of its end with the
/// mark of a broken service, which init's worker shows from the kernel
/// log once the port is the kernel's, each exactly once and in this order;
/// no line of a new driver or of a reconnection.
fn broken_lines(lines: &[String]) -> Result<(), String> {
    let broken = CRASH_DECISIONS[4];
    let once = |what: &str, wanted: &dyn Fn(&str) -> bool| one_line(lines, what, wanted);
    let steps = [
        once("the shell's crashing", &|l| l == CRASHING)?,
        once("the shell's broken", &|l| l == BROKEN)?,
        once("the driver's fault", &driver_fault)?,
        once("uart's end", &|l| uart_ended(l, broken))?,
    ];
    if !steps.is_sorted() || lines.iter().any(|l| l == UART_LINE || l == RECONNECTED) {
        return Err(format!(
            "{CRASHING:?}, {BROKEN:?}, the fault and uart's end expected in this order, and no new driver: {lines:?}"
        ));
    }
    Ok(())
}

/// The header of the shell's `ps`, whole.
const PS_HEADER: &str = "name             state     prio fails restarts        handles       pages";

/// The columns of `line` when it is the row of `name` in the shell's `ps`
/// (spec 13.6): the name, a state, priority/ceiling, failures, restarts,
/// handles live/retired/limit and pages used/quota.
fn ps_row<'a>(line: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    let numbers = |col: &str, n: usize| {
        let parts: Vec<&str> = col.split('/').collect();
        parts.len() == n && parts.iter().all(|p| p.parse::<u64>().is_ok())
    };
    let row = cols.len() == 7
        && cols[0] == name
        && cols[1].bytes().all(|b| b.is_ascii_lowercase())
        && numbers(cols[2], 2)
        && numbers(cols[3], 1)
        && numbers(cols[4], 1)
        && numbers(cols[5], 3)
        && numbers(cols[6], 2);
    row.then_some(cols)
}

/// The pages used and the quota of `line` when it is the row of `name`
/// in the shell's `mem`: `<name> <used> of <quota> pages`.
fn mem_row(line: &str, name: &str) -> Option<(u64, u64)> {
    match line.split_whitespace().collect::<Vec<_>>()[..] {
        [n, used, "of", quota, "pages"] if n == name => {
            Some((used.parse().ok()?, quota.parse().ok()?))
        }
        _ => None,
    }
}

/// The five numbers of the line of the shell's `bench` (spec 13.6): the
/// least, mean and most of 1000 round trips of PING and the longest
/// latencies of a timer that woke the kernel from `wfi` (x2 of
/// KERNEL_STATS) and of one that came while a thread or the kernel ran
/// (x3), each in ns.
fn bench_numbers(line: &str) -> Option<[u64; 5]> {
    let template = "bench: ping round trip over 1000 rounds: min # ns, mean # ns, max # ns; \
                    timer latency max # ns; interrupt latency max # ns";
    numbers(line, template)?.try_into().ok()
}

/// The numbers of `line` when it is `template` word by word, with a
/// number at each `#`.
fn numbers(line: &str, template: &str) -> Option<Vec<u64>> {
    let words = line.split_whitespace();
    let mut numbers = Vec::new();
    for (word, wanted) in words.clone().zip(template.split_whitespace()) {
        match wanted.strip_prefix('#') {
            Some(rest) => numbers.push(word.strip_suffix(rest)?.parse().ok()?),
            None if word == wanted => {}
            None => return None,
        }
    }
    (words.count() == template.split_whitespace().count()).then_some(numbers)
}

/// Whether `line` is the shell's `uptime`: `up <seconds>.<ms> s`, with
/// three digits of milliseconds.
fn is_uptime(line: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    line.strip_prefix("up ")
        .and_then(|l| l.strip_suffix(" s"))
        .and_then(|l| l.split_once('.'))
        .is_some_and(|(s, ms)| digits(s) && digits(ms) && ms.len() == 3)
}

/// Booting the ELF leaves x0 = 0; the kernel must say why it stops. It
/// says so before it read the device tree, so with no port: its panic
/// stays in the kernel log, which xtask reads from the guest's RAM through
/// QEMU's monitor (ring, spec 3.2), after the line the kernel said first.
fn elf_boot_reports_missing_device_tree() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let port = ring::free_port()?;
    let dump = ring::path(&target_dir(), "elf-boot.ram");
    let mut cmd = qemu::command(&qemu::VIRT, &a.elf, None);
    cmd.args(["-display", "none", "-serial", "null"])
        .args(ring::monitor_args(port));
    const MARKER: &str = "no device tree in x0";
    let text = ring::wait_for(cmd, port, &dump, MARKER, BOOT_TIMEOUT)?;
    let lines: Vec<&str> = text.lines().collect();
    let first = lines.first().copied().unwrap_or_default();
    if !is_booting(first) || !lines.iter().any(|l| l.contains("KERNEL PANIC")) {
        return Err(format!(
            "the kernel log in RAM has no first line `stafeto <version> booting` and panic: {text:?}"
        ));
    }
    println!("ELF boot: the panic before the device tree is in the kernel log in RAM");
    Ok(())
}

/// A boot image that is missing, cut short, damaged or not whole pages
/// stops the boot with a panic that says what is wrong (spec 3.3, 13.1).
/// The cases: no boot image; the image without the last byte of init; the
/// image's signature spoiled; init's signature spoiled; the image with a
/// byte past its whole pages; an init whose data segment is
/// bigger than a memory object can be, which the kernel cannot load.
fn bad_boot_images_stop_the_boot() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let good =
        std::fs::read(&a.boot_image).map_err(|e| format!("{}: {e}", a.boot_image.display()))?;
    let init = bootimg::BootImage::parse(&good)
        .map_err(|e| e.to_string())?
        .files()
        .next()
        .ok_or("the boot image has no files")?;
    let (init_at, init_end) = (init.offset as usize, init.offset as usize + init.data.len());
    let mut odd = good.clone();
    odd.push(0);
    let mut unsigned = good.clone();
    unsigned[0] = b's';
    let mut bad_init = good.clone();
    bad_init[init_at] = b's';
    let huge = raw_init(&[LDR_X0_X0], false, HUGE_DATA)?;
    let cases = [
        (None, "no boot image"),
        (Some(&good[..init_end - 1]), "boot image: cut short"),
        (Some(&unsigned[..]), "boot image: no STAFBOOT signature"),
        (
            Some(&bad_init[..]),
            "boot image: init: no STAFPROG signature",
        ),
        (Some(&odd[..]), "boot image: not whole pages"),
        (
            Some(&huge[..]),
            "init: no memory object for its data segment",
        ),
    ];
    let path = target_dir().join("bad-boot.img");
    for (bytes, marker) in cases {
        if let Some(b) = bytes {
            std::fs::write(&path, b).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        let image = bytes.map(|_| path.as_path());
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, image);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
        qemu::expect_powered_off(&o)?;
        qemu::expect_marker(&o, "KERNEL PANIC")?;
        qemu::expect_marker(&o, marker)?;
    }
    Ok(())
}

/// An init that faults or is killed stops the machine (spec 7.9). At a
/// fault the kernel prints the fault and init's registers, panics with
/// the fault, and the machine powers off. The cases: a load through a
/// null pointer; a store to init's read-only data and a branch into it,
/// which its protection forbids (spec 3.3). An init that kills its own
/// process makes the kernel panic with «killed», and no fault is printed.
fn init_fault_stops_the_machine() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let path = target_dir().join("fault-init.img");
    let run = |image: Vec<u8>| {
        std::fs::write(&path, image).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&path));
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
        qemu::expect_powered_off(&o)?;
        qemu::expect_marker(&o, "KERNEL PANIC")?;
        Ok::<_, String>(o)
    };
    let cases: [(&[u32], bool, &str, &str, u64); 3] = [
        (
            &[LDR_X0_X0],
            false,
            "data abort from EL0 (EC 0x24)",
            "ESR=0x92000006 FAR=0x0 ELR=0x200000",
            0x20_0000,
        ),
        (
            &[ADR_X1_NEXT_PAGE, STR_X0_X1],
            true,
            "data abort from EL0 (EC 0x24)",
            "ESR=0x9200004f FAR=0x201000 ELR=0x200004",
            0x20_0004,
        ),
        (
            &[B_NEXT_PAGE],
            true,
            "instruction abort from EL0 (EC 0x20)",
            "ESR=0x8200000f FAR=0x201000 ELR=0x201000",
            0x20_1000,
        ),
    ];
    for (code, rodata, class, fault, elr) in cases {
        let o = run(raw_init(code, rodata, 0)?)?;
        qemu::expect_line(&o, &format!("process fault: {class} {fault}"))?;
        qemu::expect_line(&o, &init_registers(elr))?;
        qemu::expect_line(&o, &format!("init terminated by a fault: {fault}"))?;
    }
    let o = run(raw_init(&KILL_ITSELF, false, 0)?)?;
    qemu::expect_line(&o, "init terminated: Killed")?;
    if let Some(l) = o.lines.iter().find(|l| l.starts_with("process fault")) {
        return Err(format!("an init that killed itself faulted: {l}"));
    }
    Ok(())
}

/// Spec 16.1: the panic shows the records of the kernel log that nobody
/// showed or took, before its own report. An init of xtask's own
/// (raw_init) makes a device window over the console's page through its
/// system resource, which takes the port from the kernel (spec 3.2),
/// writes `pan-log` with debug_write and loads from address 0: the kernel
/// puts the line of the fault and init's registers into its log, and the
/// panic shows `pan-log`, the line and the registers, in that order,
/// before its line KERNEL PANIC and the line of its cause, every line
/// whole; the machine powers off.
fn panic_prints_the_log_nobody_showed() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let resource = abi::INIT_RESOURCE.0;
    let mut code = Vec::new();
    code.extend(mov(0, resource));
    code.extend(mov(1, CONSOLE_PA));
    code.extend(mov(2, bootimg::PAGE_SIZE));
    code.push(svc(abi::Call::DeviceWindowCreate.number()));
    code.extend(mov(0, resource));
    code.extend(mov(1, 8));
    code.extend(mov(2, u64::from_le_bytes(*b"pan-log\n")));
    code.push(svc(abi::Call::DebugWrite.number()));
    let elr = RAW_INIT_ENTRY + 4 * code.len() as u64;
    // debug_write leaves 0 in x0: the load is from page 0.
    code.push(LDR_X0_X0);
    let path = target_dir().join("panic-log-init.img");
    std::fs::write(&path, raw_init(&code, false, 0)?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&path));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_powered_off(&o)?;
    let at = |what: &str, found: &dyn Fn(&str) -> bool| {
        o.lines
            .iter()
            .position(|l| found(l))
            .ok_or_else(|| format!("no line of {what}; the lines: {:?}", o.lines))
    };
    let fault = format!("ESR=0x92000006 FAR=0x0 ELR={elr:#x}");
    let fault_line = format!("process fault: data abort from EL0 (EC 0x24) {fault}");
    let cause = format!("init terminated by a fault: {fault}");
    let order = [
        at("pan-log", &|l| l == "pan-log")?,
        at("the fault", &|l| l == fault_line)?,
        at("x0", &|l| l.starts_with("x0  0x"))?,
        at("init's registers", &|l| l == init_registers(elr))?,
        at("the panic", &|l| l.starts_with("KERNEL PANIC: "))?,
        at("its cause", &|l| l == cause)?,
    ];
    if !order.is_sorted() {
        return Err(format!(
            "the log did not come before the panic in its order: lines {order:?}"
        ));
    }
    Ok(())
}

/// The line of init's registers the kernel prints at its fault
/// (exceptions::user_fault) for an init of raw_init faulting at `elr`: SP
/// at abi::INIT_STACK_TOP, 0 in SPSR and TPIDR_EL0.
fn init_registers(elr: u64) -> String {
    format!(
        "sp_el0 0x0000000100000000  elr {elr:#018x}  spsr 0x0000000000000000  tpidr_el0 0x0000000000000000"
    )
}

/// A kernel that executes an undefined instruction must name the exception
/// class, print the registers, and its backtrace must name the interrupted
/// instruction: proof that exception entry recorded a frame, beyond the printing of
/// the panic handler's own frames (they would print with no record at all).
fn fault_report() -> Result<(), String> {
    let a = build(Variant::FaultProbe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_not_timed_out(&o)?;
    for marker in ["unknown or undefined instruction", "x0  0x", "backtrace ("] {
        qemu::expect_marker(&o, marker)?;
    }
    // The probe's record behind its window comes once, before the report.
    let logged: Vec<usize> = (0..o.lines.len())
        .filter(|&i| o.lines[i] == "probe-log")
        .collect();
    let report = o.lines.iter().position(|l| l.starts_with("x0  0x"));
    if !matches!((&logged[..], report), ([at], Some(r)) if *at < r) {
        return Err(format!(
            "the record nobody showed did not come once before the report: {:?}",
            o.lines
        ));
    }
    qemu::backtrace_names_the_fault(&o.lines)
}

/// `llvm-nm -C`, defined symbols only, on `elf`.
fn nm_defined(elf: &Path) -> Result<String, String> {
    stdout_of(
        Command::new(llvm_tool("llvm-nm")?)
            .args(["-C", "--defined-only"])
            .arg(elf),
    )
}

/// The image that ships carries none of the kernel's own tests (spec 3.4):
/// no symbol of `elf` lies in `kernel::ktest` or `kernel::testpoint`
/// (qemu::test_symbols).
fn no_test_symbols(elf: &Path) -> Result<(), String> {
    let nm = nm_defined(elf)?;
    let found = qemu::test_symbols(&nm);
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} carries test symbols it must not ship:\n{}",
            elf.display(),
            found.join("\n")
        ))
    }
}

/// `no_test_symbols` is not a check on an image that never carries test
/// symbols at all: the ktest build's own ELF does.
fn test_build_carries_test_symbols() -> Result<(), String> {
    let a = build(Variant::Test)?;
    let nm = nm_defined(&a.elf)?;
    if qemu::test_symbols(&nm).is_empty() {
        Err(format!(
            "{} has no test symbols; no_test_symbols would pass on anything",
            a.elf.display()
        ))
    } else {
        Ok(())
    }
}

/// The ELF files of the programs of the boot image that ships and of the
/// test images, each with the profile of its image: the copies their
/// images were built from (`image_elf`).
fn program_elfs() -> Result<Vec<(PathBuf, Profile)>, String> {
    let mut elfs = Vec::new();
    for (name, programs, profile) in [
        ("boot.img", &BOOT_PROGRAMS[..], BOOT_PROFILE),
        ("boot-test.img", &TEST_PROGRAMS[..], TEST_PROFILE),
        (
            "boot-test-place-late.img",
            &TEST_PLACE_LATE_PROGRAMS[..],
            TEST_PROFILE,
        ),
        (
            "boot-test-timer-low.img",
            &TEST_TIMER_LOW_PROGRAMS[..],
            TEST_PROFILE,
        ),
        ("boot-svc.img", &SVC_PROGRAMS[..], TEST_PROFILE),
        ("boot-cycle.img", &CYCLE_PROGRAMS[..], TEST_PROFILE),
        ("boot-ceiling.img", &CEILING_PROGRAMS[..], TEST_PROFILE),
        ("boot-end-off.img", &END_OFF_PROGRAMS[..], TEST_PROFILE),
        ("boot-end-reset.img", &END_RESET_PROGRAMS[..], TEST_PROFILE),
        (
            "boot-power-button.img",
            &POWER_BUTTON_PROGRAMS[..],
            TEST_PROFILE,
        ),
    ] {
        let image = build_boot_image(name, programs, profile)?;
        for (_, package, _, _) in programs {
            elfs.push((private_elf(&image, package), profile));
        }
    }
    Ok(elfs)
}

/// Init's program as the boot image at `path` carries it: its header and
/// segments, with no symbols and no debug information.
fn init_program(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    bootimg::BootImage::parse(&bytes)
        .and_then(bootimg::BootImage::init)
        .map(<[u8]>::to_vec)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Spec 13.4, 15.2: the init of the boot image that ships carries no
/// record of init's test table, whose names the init of the image of that
/// table carries: each of TEST_TABLE_NAMES is looked for in the bytes of
/// both programs (`init_program`), those of INIT_WORDS only in the second.
fn shipping_init_has_no_test_table() -> Result<(), String> {
    let shipping = init_program(&build_boot_image("boot.img", &BOOT_PROGRAMS, BOOT_PROFILE)?)?;
    let testing = init_program(&build_boot_image(
        "boot-svc.img",
        &SVC_PROGRAMS,
        TEST_PROFILE,
    )?)?;
    let carries =
        |bytes: &[u8], name: &str| bytes.windows(name.len()).any(|w| w == name.as_bytes());
    for name in TEST_TABLE_NAMES {
        if carries(&shipping, name) && !INIT_WORDS.contains(&name) {
            return Err(format!(
                "the init that ships carries {name:?}, the name of a record of the test table"
            ));
        }
        if !carries(&testing, name) {
            return Err(format!(
                "the init of the test table lacks its record {name}"
            ));
        }
    }
    println!(
        "no record of the test table in the init that ships, {} names",
        TEST_TABLE_NAMES.len() - INIT_WORDS.len()
    );
    Ok(())
}

/// The start of the panic of rt on BAD_HANDLE (rt::sys), which a program
/// carries only when it links that panic.
const STRICT_PANIC: &[u8] = b"BAD_HANDLE from";

/// Spec 5.4: every program of the test images, built with `checked`,
/// carries the panic on BAD_HANDLE, and no program of the boot image that
/// ships, built with `--release`, does: there the code comes back.
fn strict_panic_only_in_checked_programs() -> Result<(), String> {
    let elfs = program_elfs()?;
    for (elf, profile) in &elfs {
        let bytes = std::fs::read(elf).map_err(|e| format!("{}: {e}", elf.display()))?;
        let strict = bytes.windows(STRICT_PANIC.len()).any(|w| w == STRICT_PANIC);
        if strict != (*profile == Profile::Checked) {
            return Err(format!(
                "{} of the profile {} {} the panic on BAD_HANDLE",
                elf.display(),
                profile.dir(),
                if strict { "carries" } else { "lacks" }
            ));
        }
    }
    println!(
        "the panic on BAD_HANDLE in the checked programs alone, {} ELF files",
        elfs.len()
    );
    Ok(())
}

/// The library calls of a 128-bit division, unsigned and signed, which
/// the time scale leaves out of the kernel and the programs (spec 10,
/// abi::time::Scale).
const U128_DIVISION: [&str; 4] = ["__udivti3", "__umodti3", "__divti3", "__modti3"];

/// Which of U128_DIVISION the symbols `nm` listed define.
fn u128_division(nm: &str) -> Vec<&'static str> {
    U128_DIVISION
        .into_iter()
        .filter(|name| {
            nm.lines()
                .any(|l| l.split_whitespace().last() == Some(name))
        })
        .collect()
}

/// Spec 10: ticks and nanoseconds convert by a multiply and a shift, so
/// neither the ELF of the normal kernel nor any program of the two boot
/// images, each of its own profile (program_elfs), links a 128-bit
/// division.
fn no_u128_division_is_linked() -> Result<(), String> {
    let programs = program_elfs()?.into_iter().map(|(elf, _)| elf);
    let elfs: Vec<_> = [build(Variant::Normal)?.elf]
        .into_iter()
        .chain(programs)
        .collect();
    for elf in &elfs {
        let found = u128_division(&nm_defined(elf)?);
        if !found.is_empty() {
            return Err(format!(
                "{} links a 128-bit division: {}",
                elf.display(),
                found.join(", ")
            ));
        }
    }
    println!("no 128-bit division in {} ELF files", elfs.len());
    Ok(())
}

/// A kernel that recurses without end must report the overflow from the
/// emergency stack and power off: the report names the real ELR inside the
/// recursive function, and its backtrace goes on into the recursion on the
/// kernel stack. The function's address range comes from the ELF's symbols.
fn stack_overflow_report() -> Result<(), String> {
    let a = build(Variant::OverflowProbe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_powered_off(&o)?;
    for marker in ["kernel stack overflow", "backtrace ("] {
        qemu::expect_marker(&o, marker)?;
    }
    let nm = stdout_of(
        Command::new(llvm_tool("llvm-nm")?)
            .args(["-C", "--print-size", "--defined-only"])
            .arg(&a.elf),
    )?;
    let f = qemu::symbol_range(&nm, OVERFLOW_PROBE_FN)
        .ok_or_else(|| format!("{OVERFLOW_PROBE_FN} is not in {}", a.elf.display()))?;
    qemu::overflow_report_names(&o.lines, f)
}

/// Kernel built with `ktest` on machine `m`: runs its tests, prints
/// `TESTS DONE` and powers the machine off through PSCI (spec 14). On 2
/// GiB the tests also cover RAM the boot page tables did not map. Every
/// test the kernel counts passes once. The `icount` build runs under
/// qemu::ICOUNT, where virtual time counts instructions: the tests that
/// depend on how much of a quantum is left run only there. A hang, such
/// as a quantum that never ends, fails at TEST_TIMEOUT. Gives the number
/// of tests that passed. The boot report names `m`'s PSCI conduit, as
/// the kernel took it from the device tree (on VIRT_EL2 SMC).
fn kernel_tests(m: &qemu::Machine, variant: Variant) -> Result<usize, String> {
    measured_tests(m, variant, &mut [0; 64], &mut DetailBaseline::default())
}

#[derive(Default)]
struct DetailBaseline {
    ready: u64,
    stretches: Vec<(u64, u64)>,
}

static DETAIL_BREAK: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn detail_breaks() -> Result<(), String> {
    for (feature, reason) in [
        ("sys-out", "receive closed before wake"),
        ("last-run", "repeated RUN"),
        ("obj-inside", "OBJ hold difference above 16"),
        ("tick", "tick regressed"),
        ("slow-writer", "past its guard"),
        ("copy-live-index", "retired COPY number"),
    ] {
        let out = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
            .args(["stamps-detail-probe", feature])
            .output()
            .map_err(|e| e.to_string())?;
        let error = String::from_utf8_lossy(&out.stderr);
        if out.status.success()
            || !error.contains(reason)
            || (feature == "slow-writer" && !error.contains("threads_ready="))
        {
            return Err(format!(
                "break-detail-{feature}: expected {reason}, got {error}"
            ));
        }
        println!(
            "break-detail-{feature}: {}",
            error.lines().last().unwrap_or_default()
        );
    }
    pc_profile::identity_break()
}

fn detail_holds(m: &qemu::Machine) -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("stamps-detail-probe")
        && let Some(feature) = args.next()
    {
        DETAIL_BREAK.get_or_init(|| format!("break-detail-{feature}"));
    }
    let mut base = [0; 64];
    let mut detail = [0; 64];
    let mut baseline = DetailBaseline::default();
    measured_tests(m, Variant::TestIcountStamps, &mut base, &mut baseline)?;
    let result = measured_tests(m, Variant::TestDetail, &mut detail, &mut baseline);
    if detail.iter().all(|&v| v == 0) {
        return result.map(drop);
    }
    let mut errors = Vec::new();
    let mut maximum = 0;
    for (kind, (a, b)) in base.into_iter().zip(detail).enumerate() {
        // Detail code inside a hold makes it longer. A shorter one says that the plain run took a
        // rarer path; it is printed, and fails when the two runs no longer look alike.
        maximum = maximum.max(b.saturating_sub(a));
        let shorter = a.saturating_sub(b);
        if shorter > 16 {
            println!(
                "OBJ hold shorter with detail: {}: {a} -> {b}",
                obj_kind_name(kind)
            );
        }
        if (a == 0) != (b == 0) || b.saturating_sub(a) > 16 || shorter > 64 {
            errors.push(format!("{}: {a} -> {b}", obj_kind_name(kind)));
        }
    }
    println!("OBJ hold growth with detail: maximum {maximum} of 16 instructions");
    if errors.is_empty() {
        result.map(drop)
    } else {
        Err(format!(
            "OBJ hold difference above 16: {}",
            errors.join(", ")
        ))
    }
}

fn measured_tests(
    m: &qemu::Machine,
    variant: Variant,
    holds: &mut [u64; 64],
    baseline: &mut DetailBaseline,
) -> Result<usize, String> {
    let icount = matches!(
        variant,
        Variant::TestIcount
            | Variant::TestIcountStamps
            | Variant::TestDetail
            | Variant::TestIcountStampsPc
            | Variant::TestIcountItsSlow
            | Variant::TestIcountItsLoop
            | Variant::TestIcountMapLazyPortion
    );
    // The tests of a kind of build run in two images: the first holds the
    // tests of the calls, the second the EL0 tests (Variant::el0_half).
    // Each is judged by its own count; the lines and the passes join.
    let mut lines = Vec::new();
    let mut passed = Vec::new();
    for half in std::iter::once(variant).chain(variant.el0_half()) {
        let a = build(half)?;
        let mut cmd = qemu::command(m, &a.image, Some(&a.boot_image));
        cmd.args(qemu::HEADLESS);
        if icount {
            cmd.args(qemu::ICOUNT);
        }
        // TCG with several CPUs takes half as long again.
        let limit = if qemu::cpus() > 1 {
            TEST_TIMEOUT * 3 / 2
        } else {
            TEST_TIMEOUT
        };
        let o = run_until(cmd, limit, None, &a.elf)?;
        for line in o.lines.iter().filter(|line| line.contains("full info ")) {
            println!("{line}");
        }
        let r = qemu::parse_report(&o.lines);
        qemu::counted_verdict(&o, &r, None)?;
        qemu::expect_line(&o, &format!("psci       {}", m.psci()))?;
        wcet::note_run(&a.elf, &o.lines);
        lines.extend(o.lines);
        passed.extend(r.passed);
    }
    for name in ICOUNT_TESTS {
        if name == "ipc_round_trip_is_measured" {
            continue;
        }
        if passed.iter().any(|p| p == name) != icount {
            return Err(format!(
                "{name} must pass in the icount build and only there"
            ));
        }
    }
    if !passed.iter().any(|p| p == "ipc_round_trip_is_measured") {
        return Err("the round-trip measurement did not pass".into());
    }
    // The last test of each image: a run that left a whole image out fails.
    for last in [EL0_LAST_TEST, CALLS_LAST_TEST] {
        if !passed.iter().any(|p| p == last) {
            return Err(format!(
                "{last} did not pass: an image of the tests did not run"
            ));
        }
    }
    let under = if icount { " under icount" } else { "" };
    println!("kernel tests{under} on {}: {} passed", m.name, passed.len());
    if icount {
        let mut measured = Vec::new();
        for (what, rows) in [
            ("ipc round trip", &ROUND_TRIP_ROWS[..]),
            ("memory portions", &MEMORY_PORTION_ROWS[..]),
            ("timer portions", &TIMER_PORTION_ROWS[..]),
            ("interrupt path", &INTERRUPT_PATH_ROWS[..]),
            ("device window", &WINDOW_ROWS[..]),
            ("upcall", &UPCALL_ROWS[..]),
            ("teardown portions", &TEARDOWN_ROWS[..]),
            ("suspension scopes", &SUSPENSION_ROWS[..]),
        ] {
            let ticks = ticks_of(&lines, what, rows)?;
            println!("{what} ticks on {}: {}", m.name, rows_of(rows, &ticks));
            measured.push((what, rows, ticks));
        }
        let (_, _, ticks) = measured
            .iter()
            .find(|(what, ..)| *what == "teardown portions")
            .ok_or("no teardown portions measured")?;
        check_threads_rows(m.name, ticks)?;
        wake_rows::check(m.name, &lines)?;
        *holds = obj_holds(&lines)?;
        check_obj_hold(m.name, holds)?;
        check_cleanup_sections(m.name, &lines)?;
        check_its_segment(m.name, &lines)?;
        let (margin, to_term) = b_margin(m.name, &measured, &lines)?;
        println!(
            "B margin on {}: {margin} of {KERNEL_B_MAX}, {to_term} of TERM_B {TERM_B}",
            m.name
        );
        let (_, rows, ticks) = measured
            .iter()
            .find(|(what, ..)| *what == "teardown portions")
            .ok_or("no teardown portions measured")?;
        // One OBJ take in this cleanup portion (spec 16.5).
        let limit = if matches!(variant, Variant::TestDetail) {
            baseline.ready + 44 + 12
        } else {
            THREADS_MAX
        };
        let room = guard_margin("teardown portions", rows, ticks, "threads_ready", limit)?;
        if matches!(variant, Variant::TestIcountStamps) {
            baseline.ready = limit - room;
            baseline.stretches = stretches_by_takes(&lines)?;
        }
        if matches!(variant, Variant::TestDetail) {
            let current = stretches_by_takes(&lines)?;
            if current.len() != baseline.stretches.len() {
                return Err("detail: different OBJ take counts".into());
            }
            for ((k, c), &(takes, before)) in current.into_iter().zip(&baseline.stretches) {
                if k != takes || c > before + 110 + 44 * k {
                    return Err(format!(
                        "detail: stretch k={k} ticks={c}, baseline k={takes} ticks={before}"
                    ));
                }
            }
        }
    }
    match variant {
        Variant::Baseline => measure::record_as(m, &lines, "baseline "),
        Variant::Trace => measure::record_as(m, &lines, "trace "),
        Variant::TestIcount => measure::record_as(m, &lines, measure::ICOUNT),
        // The numbers of a debug build stay out of the files of measures.
        Variant::TestIcountStamps
        | Variant::TestDetail
        | Variant::TestIcountStampsPc
        | Variant::TestIcountItsSlow
        | Variant::TestIcountItsLoop
        | Variant::TestItsWaitNoPoll
        | Variant::TestItsMappedReads
        | Variant::TestItsMappedTrustsSent
        | Variant::TestLpiGateOpen
        | Variant::TestLpiGateOpenEl0
        | Variant::TestLpiGateBoundOnly
        | Variant::TestLpiGateBoundOnlyEl0
        | Variant::TestLpiGateHandOffEl0
        | Variant::LpiGatePriority
        | Variant::LpiGateMask
        | Variant::TestWindowWcIgnored
        | Variant::TestWindowWcConsole
        | Variant::TestDmaPinNoRef
        | Variant::TestDmaPinWindow
        | Variant::TestDmaPinTwice
        | Variant::WdogNoCheckTest
        | Variant::WdogFeedIgnoredTest
        | Variant::WdogNoSuspectTest
        | Variant::WdogNoLastTest
        | Variant::WdogFeedRevivesTest
        | Variant::WdogNoRightTest
        | Variant::WdogSaysArmedTest
        | Variant::WdogOneCpuTest
        | Variant::WdogDecideOnlyTest
        | Variant::TestRefundAfterQuota
        | Variant::TestRefundTwice
        | Variant::TestDebug(_)
        | Variant::TestSuspendContinuation
        | Variant::TestShellLevel
        | Variant::TestSecondarySctlr
        | Variant::TestLazyRights
        | Variant::TestLazyForeignMap
        | Variant::TestLazyNoAccess
        | Variant::TestProtectAbandonNew
        | Variant::TestLazyNoZero
        | Variant::TestLazyChargeTwice
        | Variant::TestLazyOffset
        | Variant::TestLazyStaleAccess
        | Variant::TestLazyNoBusy
        | Variant::TestLazyNoAlive
        | Variant::TestLazyEndedFault
        | Variant::TestLazyPairTaken
        | Variant::TestLazyUnmapKeeps
        | Variant::TestLazyFailRefund
        | Variant::TestMapOneSection
        | Variant::TestIcountMapLazyPortion
        | Variant::TestMapLateBuffers => {}
        _ => measure::record(m, &lines),
    }
    Ok(passed.len())
}

/// Measured portions and scoped components compared against B (spec 15.3).
/// Suspension control and pick rows exclude the surrounding syscall and
/// exit-loop work; their boundaries are documented with the path table.
const PORTION_LINES: [&str; 7] = [
    "memory portions",
    "timer portions",
    "interrupt path",
    "device window",
    "upcall",
    "teardown portions",
    "suspension scopes",
];

/// The kinds of section the kernel names in `obj hold kind ticks: K=N`
/// (kernel/src/obj.rs): a call by its number below 40, then the entries
/// and the cleanup of each kind of object.
fn obj_kind_name(kind: usize) -> String {
    const ENTRIES: [&str; 22] = [
        "interrupt",
        "cleanup",
        "fault",
        "other",
        "park",
        "asid",
        "clean thread",
        "clean channel",
        "clean session",
        "clean timer",
        "clean irq",
        "fire timers",
        "clean memory",
        "teardown stage",
        "reclaim",
        "drain",
        "clean msi",
        "clean budget",
        "dma_pin",
        "dma_unpin",
        "lazy fault",
        "mem_commit",
    ];
    match kind {
        // The call watchdog has the kind of the retired call 29
        // (obj::CALL_WATCHDOG).
        29 => "watchdog".to_owned(),
        // The retired call 35 lends its kind to the debug sessions.
        35 => "debug".to_owned(),
        0..40 => abi::Call::from_number(kind as u16)
            .map_or_else(|| format!("call {kind}"), |c| format!("{c:?}")),
        _ => ENTRIES
            .get(kind - 40)
            .map_or_else(|| format!("kind {kind}"), |n| (*n).to_owned()),
    }
}

/// The kinds of section of the entries other than a call and of the
/// cleanup and the turn of the loop of the way out that frees retired objects
/// (kernel/src/obj.rs, 41 to 54): each of their sections holds OBJ for at
/// most `CLEANUP_HOLD_MAX`. Kind 55, the commands of other CPUs, is left out:
/// its longest section is one indivisible thread (`cmd::serve_level`), judged
/// by `OBJ_HOLD_MAX` as a call is.
const CLEANUP_KINDS: std::ops::RangeInclusive<usize> = 41..=54;
/// The most takes of OBJ in a stretch of any kind of section, the code of a
/// test (kind 0) included: the portions of cleanup and of the long calls are
/// "outside, one section, outside", and a call takes it once (spec 8.1).
const SECTION_TAKES_MAX: u64 = 1;
/// The longest hold of OBJ of a kind of `CLEANUP_KINDS`, in instructions: a
/// portion's section is sized to 3 500 in the worst case the tests build
/// (spec 15.3), and the rest is room for the compiler.
const CLEANUP_HOLD_MAX: u64 = 3_800;

/// The lines `obj takes of kind: K k=N ticks=T` and `obj hold kind ticks:
/// K=N` over both images: fails a kind of any section whose stretch takes OBJ
/// more than `SECTION_TAKES_MAX` times (so that one section split in two,
/// which B_4 allows when it is short, fails all the same), and a kind of
/// `CLEANUP_KINDS` that holds it longer than `CLEANUP_HOLD_MAX`; it names
/// the kind.
fn check_cleanup_sections(name: &str, lines: &[String]) -> Result<(), String> {
    let mut takes = [0u64; 64];
    let mut holds = [0u64; 64];
    for line in lines {
        if let Some(rest) = line.strip_prefix("obj takes of kind: ") {
            let mut fields = rest.split_whitespace();
            let kind = fields.next().and_then(|k| k.parse::<usize>().ok());
            let k = fields
                .next()
                .and_then(|k| k.strip_prefix("k="))
                .and_then(|k| k.parse::<u64>().ok());
            let (Some(kind), Some(k)) = (kind, k) else {
                return Err(format!("the kernel printed {line:?} for OBJ"));
            };
            if kind < takes.len() {
                takes[kind] = takes[kind].max(k);
            }
        } else if let Some(rest) = line.strip_prefix("obj hold kind ticks: ") {
            let parsed = rest.split_once('=').and_then(|(k, n)| {
                Some((
                    k.trim().parse::<usize>().ok()?,
                    n.trim().parse::<u64>().ok()?,
                ))
            });
            let Some((kind, n)) = parsed else {
                return Err(format!("the kernel printed {line:?} for OBJ"));
            };
            if kind < holds.len() {
                holds[kind] = holds[kind].max(n);
            }
        }
    }
    let mut problems = Vec::new();
    for (kind, &k) in takes.iter().enumerate() {
        if k > SECTION_TAKES_MAX {
            let what = if kind == 0 {
                "the code of a test".to_owned()
            } else {
                obj_kind_name(kind)
            };
            problems.push(format!(
                "{what} (kind {kind}) takes OBJ {k} times in a stretch, {SECTION_TAKES_MAX} allowed"
            ));
        }
    }
    for kind in CLEANUP_KINDS {
        if holds[kind] > CLEANUP_HOLD_MAX {
            problems.push(format!(
                "{} (kind {kind}) holds OBJ for {}, {CLEANUP_HOLD_MAX} allowed",
                obj_kind_name(kind),
                holds[kind]
            ));
        }
    }
    let most = CLEANUP_KINDS.map(|kind| holds[kind]).max().unwrap_or(0);
    let k = takes.iter().copied().max().unwrap_or(0);
    println!(
        "OBJ in the sections on {name}: every kind takes it {k} times at most (of {SECTION_TAKES_MAX}), kinds 41-54 hold it {most} at most (of {CLEANUP_HOLD_MAX})"
    );
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "OBJ in the sections on {name}: {}",
            problems.join("; ")
        ))
    }
}

/// The longest hold of OBJ per kind of section over the kernel tests of
/// both images, from the lines `obj hold kind ticks: K=N`: the longest of
/// them, the section of the ASIDs (kind 45) included, may not pass
/// OBJ_HOLD_MAX. Kind 0 is the code of a test and counts nowhere.
fn obj_holds(lines: &[String]) -> Result<[u64; 64], String> {
    let mut longest = [0u64; 64];
    for line in lines {
        let Some(rest) = line.strip_prefix("obj hold kind ticks: ") else {
            continue;
        };
        let Some((kind, ticks)) = rest.split_once('=') else {
            return Err(format!("the kernel printed {line:?} for OBJ"));
        };
        let (Ok(kind), Ok(ticks)) = (kind.trim().parse::<usize>(), ticks.trim().parse::<u64>())
        else {
            return Err(format!("the kernel printed {line:?} for OBJ"));
        };
        if kind != 0 && kind < longest.len() {
            longest[kind] = longest[kind].max(ticks);
        }
    }
    Ok(longest)
}

fn check_obj_hold(name: &str, longest: &[u64; 64]) -> Result<(), String> {
    const ASID: usize = 45;
    let (kind, held) = longest
        .iter()
        .enumerate()
        .max_by_key(|&(_, &held)| held)
        .map(|(kind, &held)| (kind, held))
        .ok_or("the kernel printed no obj hold ticks")?;
    if held == 0 {
        return Err("the kernel printed no obj hold ticks".to_owned());
    }
    println!(
        "OBJ hold on {name}: longest={held} ({}) of OBJ_HOLD_MAX {OBJ_HOLD_MAX}",
        obj_kind_name(kind)
    );
    let over: Vec<String> = longest
        .iter()
        .enumerate()
        .filter(|&(_, &held)| held > OBJ_HOLD_MAX)
        .map(|(kind, &held)| format!("{}={held}", obj_kind_name(kind)))
        .collect();
    if !over.is_empty() {
        return Err(format!(
            "OBJ hold on {name}: {} past OBJ_HOLD_MAX {OBJ_HOLD_MAX}",
            over.join(", ")
        ));
    }
    println!(
        "OBJ hold of an ASID section on {name}: {} of OBJ_HOLD_MAX {OBJ_HOLD_MAX}",
        longest[ASID]
    );
    if let Some(hint) = guard_lower_hint(
        "OBJ_HOLD_MAX",
        OBJ_HOLD_MAX - held,
        OBJ_HOLD_SLACK,
        OBJ_HOLD_MAX,
        OBJ_HOLD_KEEP,
    ) {
        println!("{hint}");
    }
    Ok(())
}

/// The longest row of the PORTION_LINES among the `measured` lines (name,
/// rows, ticks), with its line: the blocking time B of every level (spec
/// 15.3). The teardown row `threads` is a count of threads and takes no
/// part. Shown on its own so that a change of the longest row stands out
/// in the output of `ci`; `kernel_tests` fails it above KERNEL_B_MAX.
fn blocking_time<'a>(measured: &[(&'a str, &[&'a str], Vec<u64>)]) -> (&'a str, &'a str, u64) {
    measured
        .iter()
        .filter(|(what, _, _)| PORTION_LINES.contains(what))
        .flat_map(|(what, rows, ticks)| {
            rows.iter()
                .zip(ticks)
                .map(move |(row, &n)| (*what, *row, n))
        })
        .filter(|&(what, row, _)| (what, row) != ("teardown portions", "threads"))
        .max_by_key(|&(_, _, n)| n)
        .unwrap_or(("none", "none", 0))
}

/// The longest stretch between two polls for an interrupt with each count
/// k of takes of OBJ, from the lines `obj takes ticks: k=C` of the kernel
/// (kernel/src/obj.rs; the last k counts that many takes and more): pairs
/// (k, C).
fn stretches_by_takes(lines: &[String]) -> Result<Vec<(u64, u64)>, String> {
    let mut by_k = std::collections::BTreeMap::new();
    for line in lines {
        let Some(rest) = line.strip_prefix("obj takes ticks: ") else {
            continue;
        };
        let parsed = rest.split_once('=').and_then(|(k, c)| {
            Some((k.trim().parse::<u64>().ok()?, c.trim().parse::<u64>().ok()?))
        });
        let Some((k, c)) = parsed else {
            return Err(format!("the kernel printed {line:?} for OBJ"));
        };
        let longest = by_k.entry(k).or_insert(0);
        *longest = c.max(*longest);
    }
    if by_k.is_empty() {
        return Err("the kernel printed no obj takes ticks".to_owned());
    }
    Ok(by_k.into_iter().collect())
}

/// The blocking time of a call on `cpus` CPUs: each take of OBJ in a
/// stretch may wait for the holds of the (N-1) other CPUs, so B_N is the
/// largest C + k * (N-1) * OBJ_HOLD_MAX over the stretches (k, C), and over
/// B with one take (the rows, measured apart from the stretches). The term
/// and the k that give it.
fn b_n(cpus: u64, b: u64, stretches: &[(u64, u64)]) -> (u64, u64, u64) {
    std::iter::once((1, b))
        .chain(stretches.iter().copied())
        .map(|(k, c)| (c + k * (cpus - 1) * OBJ_HOLD_MAX, k, c))
        .max()
        .unwrap_or((0, 0, 0))
}

/// The margins of the longest portion in `measured`, which the `B on` line
/// prints, under KERNEL_B_MAX and under TERM_B; an error when it is past
/// KERNEL_B_MAX, or when B_4 with the takes of OBJ in `lines` is past
/// B4_MAX.
fn b_margin(
    name: &str,
    measured: &[(&str, &[&str], Vec<u64>)],
    lines: &[String],
) -> Result<(u64, u64), String> {
    let (what, row, n) = blocking_time(measured);
    println!("B on {name}: {row}={n} ({what})");
    let stretches = stretches_by_takes(lines)?;
    let shown: Vec<String> = stretches.iter().map(|(k, c)| format!("{k}={c}")).collect();
    println!(
        "OBJ takes on {name}: longest stretch by takes {}",
        shown.join(" ")
    );
    // The command's own work, C_cmd, is in the stretch and in the holds.
    for cpus in [2, 8] {
        let (b, k, c) = b_n(cpus, n, &stretches);
        println!(
            "B_{cpus} on {name}: {b} = {c} + {k} * {} * OBJ_HOLD_MAX {OBJ_HOLD_MAX}",
            cpus - 1
        );
    }
    let b4 = n + 3 * OBJ_HOLD_MAX;
    println!("B_4 on {name}: {b4} = B {n} + 3 * OBJ_HOLD_MAX {OBJ_HOLD_MAX}, bound {B4_MAX}");
    if b4 > B4_MAX {
        return Err(format!(
            "B_4 on {name}: {b4} = B {n} + 3 * OBJ_HOLD_MAX {OBJ_HOLD_MAX} is {} past {B4_MAX}",
            b4 - B4_MAX
        ));
    }
    // With the takes: an error past B4_MAX (B4_TAKES_ENFORCED).
    let (b4, k, c) = b_n(4, n, &stretches);
    println!(
        "B_4 with the takes on {name}: {b4} = {c} + {k} * 3 * OBJ_HOLD_MAX {OBJ_HOLD_MAX}, bound {B4_MAX}"
    );
    if b4 > B4_MAX {
        let past = format!(
            "B_4 with the takes on {name}: {b4} = {c} + {k} * 3 * OBJ_HOLD_MAX {OBJ_HOLD_MAX} is {} past {B4_MAX}",
            b4 - B4_MAX
        );
        if B4_TAKES_ENFORCED {
            return Err(past);
        }
        println!("{past}");
    }
    match KERNEL_B_MAX.checked_sub(n) {
        Some(margin) => Ok((margin, TERM_B - n)),
        None => Err(format!(
            "B on {name}: {row}={n} ({what}) is {} past KERNEL_B_MAX {KERNEL_B_MAX}",
            n - KERNEL_B_MAX
        )),
    }
}

/// The row `row` of `rows` among the `ticks`, which may not pass `max`: the
/// room left under it, or an error that names the row. The caller prints it.
fn guard_margin(
    what: &str,
    rows: &[&str],
    ticks: &[u64],
    row: &str,
    max: u64,
) -> Result<u64, String> {
    let n = rows
        .iter()
        .zip(ticks)
        .find_map(|(r, &n)| (*r == row).then_some(n))
        .ok_or_else(|| format!("the {what} line has no row {row}"))?;
    max.checked_sub(n)
        .ok_or_else(|| format!("{what} {row}={n} is {} past its guard {max}", n - max))
}

/// The lines of a run of the image `a` of the kernel tests under -icount, failed tests included.
pub(crate) fn icount_lines(a: &Artifacts) -> Result<Vec<String>, String> {
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(qemu::HEADLESS);
    cmd.args(qemu::ICOUNT);
    Ok(qemu::run_until(cmd, Duration::from_secs(300), None)?.lines)
}

/// The rows of the stage Threads of the image `a` of the kernel tests under -icount, judged as
/// `kernel_tests` judges them: for the breaks of their weights.
pub(crate) fn threads_rows_of(a: &Artifacts) -> Result<(), String> {
    let ticks = ticks_of(&icount_lines(a)?, "teardown portions", &TEARDOWN_ROWS)?;
    check_threads_rows(qemu::VIRT.name, &ticks)
}

/// The rows `THREADS_ROWS` of `teardown portions` against `THREADS_MAX`: prints the room of
/// each and how far it stands from its recorded value.
fn check_threads_rows(name: &str, ticks: &[u64]) -> Result<(), String> {
    for (row, recorded) in THREADS_ROWS {
        let room = guard_margin("teardown portions", &TEARDOWN_ROWS, ticks, row, THREADS_MAX)?;
        let now = THREADS_MAX - room;
        println!(
            "{row} margin on {name}: {room} of {THREADS_MAX}, {:+} from the recorded {recorded}",
            now as i64 - recorded as i64
        );
    }
    Ok(())
}

/// The line that asks to lower the guard `name` when its `room` under `max`
/// is larger than `slack`: the new number is the measure plus `keep` ticks,
/// the room the rule of that guard keeps (`NULL_KEEP` 4, `S5_ICOUNT_KEEP` 279, 10 % of the measure).
fn guard_lower_hint(name: &str, room: u64, slack: u64, max: u64, keep: u64) -> Option<String> {
    (room > slack).then(|| format!("lower {name} to {}", max - room + keep))
}

/// `rows` with their `ticks`, as `<row>=<n> ...`.
fn rows_of(rows: &[&str], ticks: &[u64]) -> String {
    let rows: Vec<_> = rows
        .iter()
        .zip(ticks)
        .map(|(row, n)| format!("{row}={n}"))
        .collect();
    rows.join(" ")
}

/// The numbers of the line `<what> ticks: <row>=<n> ...` that a measuring
/// test prints (`ipc round trip`, `memory portions`), one for each of
/// `rows` in that order: an error when no line has them all.
fn ticks_of(lines: &[String], what: &str, rows: &[&str]) -> Result<Vec<u64>, String> {
    let prefix = format!("{what} ticks: ");
    // Another line of the same prefix with other rows (`interrupt path
    // ticks: lpi=`) is not this one.
    let first = rows.first().map_or(String::new(), |row| format!("{row}="));
    let line = lines
        .iter()
        .filter_map(|l| l.strip_prefix(prefix.as_str()))
        .find(|rest| rest.starts_with(first.as_str()))
        .ok_or_else(|| format!("the kernel printed no {what} ticks"))?;
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != rows.len() {
        return Err(format!("the {what} line has other rows: {line:?}"));
    }
    rows.iter()
        .zip(fields)
        .map(|(row, field)| {
            field
                .strip_prefix(row)
                .and_then(|f| f.strip_prefix('='))
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| format!("{field:?} is no {row} row of the {what} line"))
        })
        .collect()
}

/// The longest segment of a wait for the ITS, in instructions under -icount
/// (`its command ticks: max=`, lpi_path_is_measured): POLLS = 1000 reads of
/// GITS_CREADR, each a look at the register and the queue's arithmetic, and
/// no more, since the kernel waits in segments (decision K3, section 5). A
/// wait that runs to its end in one loop measures the whole wait; the
/// kernel built with `its-slow` makes every wait five segments long, which
/// that breakage shows past this bound.
const ITS_SEGMENT_MAX: u64 = 20_000;

/// The ITS line of the icount run, on a machine with an ITS: the longest
/// segment of a wait at most ITS_SEGMENT_MAX. The LPI's path is printed.
fn check_its_segment(machine: &str, lines: &[String]) -> Result<(), String> {
    if let Some(lpi) = lines
        .iter()
        .find_map(|l| l.strip_prefix("interrupt path ticks: lpi="))
    {
        println!("LPI path on {machine}: {lpi} ticks");
    }
    let Some(line) = lines
        .iter()
        .find_map(|l| l.strip_prefix("its command ticks: "))
    else {
        return Ok(());
    };
    let max = line
        .split_whitespace()
        .find_map(|f| f.strip_prefix("max="))
        .and_then(|n| n.parse::<u64>().ok())
        .ok_or_else(|| format!("the its command line {line:?} has no max"))?;
    println!("ITS on {machine}: {line}, segment bound {ITS_SEGMENT_MAX}");
    if max > ITS_SEGMENT_MAX {
        return Err(format!(
            "a wait for the ITS ran {max} ticks without a segment's end, past ITS_SEGMENT_MAX {ITS_SEGMENT_MAX}"
        ));
    }
    Ok(())
}

/// The turns of the two-instruction loop between two entries under -icount
/// (`upcall window:`, tests/init/src/runtime.rs): the window of 5 us is 312
/// instructions, 156 turns. At least half of it, since the kernel drops a
/// rest under an eighth, and at most twice.
const WINDOW_TURNS: core::ops::RangeInclusive<u64> = 78..=312;

/// The window line of a run of the test init under -icount.
fn check_upcall_window(machine: &str, lines: &[String]) -> Result<(), String> {
    let line = lines
        .iter()
        .find_map(|l| l.strip_prefix("upcall window: "))
        .ok_or("the test init printed no upcall window line")?;
    let row = |name: &str| {
        line.split_whitespace()
            .find_map(|f| f.strip_prefix(name))
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| format!("the upcall window line {line:?} has no {name}"))
    };
    let (gaps, least, most) = (row("gaps=")?, row("least=")?, row("greatest=")?);
    println!("upcall window on {machine}: {line}, bounds {WINDOW_TURNS:?}");
    if gaps < 20 || !WINDOW_TURNS.contains(&least) || !WINDOW_TURNS.contains(&most) {
        return Err(format!(
            "upcall window: {line:?} is out of bounds: 20 gaps of {WINDOW_TURNS:?} turns"
        ));
    }
    Ok(())
}

/// Each kernel that does not give the interrupted code its window fails the
/// test of it, or its bounds, under -icount.
fn upcall_window_breaks() -> Result<(), String> {
    for (variant, what) in [
        (Variant::EntryNoWindow, "a window of no length"),
        (Variant::EntryNoDeadline, "no deadline for the window"),
        (Variant::EntryNoSkip, "no window at all"),
    ] {
        let a = build(variant)?;
        let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        cmd.args(qemu::ICOUNT);
        let o = run_until(cmd, TEST_TIMEOUT, None, &a.elf)?;
        let r = qemu::parse_report(&o.lines);
        let test = "code_an_entry_interrupted_has_its_time_before_the_next";
        let failed = r.failed.iter().any(|(n, _)| n == test);
        let measured = o.lines.iter().any(|l| l.starts_with("upcall window: "));
        if !failed && !(measured && check_upcall_window(qemu::VIRT.name, &o.lines).is_err()) {
            return Err(format!("the kernel with {what} did not fail {test}"));
        }
        println!("upcall window break: with {what}, {test} fails, as it must");
    }
    Ok(())
}

/// The test init (tests/init) as init of the normal build, the kernel that
/// ships, on machine `m`, under qemu::ICOUNT when `icount`, with its child
/// program (tests/child) as the second file of the boot image: each of its
/// INIT_TESTS tests passes once, the lines it, its children and the kernel
/// print for the tests come whole, CHILD_FAULTS children fault, and it
/// exits with 0, which the kernel ends with a panic that names the code
/// (qemu::expect_init_exit after `TESTS DONE`). Its first line says how
/// long a counted loop took, which under -icount must be the loop's
/// instructions; there it also prints the costs of the build that ships
/// (NORMAL_BUILD_ROWS), which fail nothing by their numbers (spec 15.3).
/// Under HVF qemu::hvf_verdict judges the run: the test of a window on a
/// hole fails, one child fewer faults, and init exits with 1. Gives the
/// number of tests that passed.
fn init_tests(m: &qemu::Machine, icount: bool) -> Result<usize, String> {
    init_tests_on(m, icount, 1)
}

/// The lines the tests of SMP stage 4 print when they ran on every one of
/// four CPUs (tests/init/src/smp.rs): each test that finds one CPU passes
/// without them.
const SMP_PROBE_LINES: [&str; 14] = [
    "smp: 4 CPUs, threads ran together on every CPU",
    "smp: service on CPU 2 worked at 30 for a client on CPU 1, then at 10",
    "smp: suspend and kill stopped the threads of the child on 4 CPUs",
    "smp: the line of a thread on CPU 2 is in the ring of CPU 2, read from CPU 0 three times",
    "smp: a client raised on CPU 1 raised its service on CPU 2 from 10 to 40",
    "smp: a timer armed on CPU 1 was let go from CPU 0, its deadline passed, the kernel went on",
    "smp: a client on CPU 1 ended with the reply from CPU 0 on its way, the kernel went on",
    "smp: a client on CPU 1 was raised while its service on CPU 2 ended, the kernel went on",
    "smp: a request after the first look of receive ended the call Interrupted, the entry came",
    "smp: a request after the first look of send ended the call Interrupted, the entry came",
    "smp: a request with a handle was taken by a receiver on another CPU in one section",
    "smp: 88 processes on 4 CPUs read only their own pages, in waves of 16 and one by one",
    "smp: a page unmapped on CPU 0 faulted the thread that read it on CPU 1",
    "smp: 4 processes that ended on CPU 0 with a thread on CPU 1 left no entry under their ASIDs",
];

/// `cargo xtask smp-probe [machine]`: the test init on `-smp 4` on the four TCG
/// machines and, on Apple silicon, the two HVF ones: all its tests, and
/// each test of SMP stage 4 on four CPUs. Then the same in the kernel with
/// the checks of OBJ (`Variant::SmpChecks`); `checks` alone runs just that.
fn smp_probes(only: Option<&String>) -> Result<(), String> {
    if only.map(String::as_str) == Some("checks") {
        init_tests_in(Variant::SmpChecks, &qemu::VIRT_V3, false, SMP_CPUS)?;
        return smp_check::idle_probe(SMP_CPUS);
    }
    if let Some(name) = only {
        let m = qemu::machine(Some(name))?;
        init_tests_on(m, false, SMP_CPUS)?;
        return init_tests_in(Variant::SmpChecks, m, false, SMP_CPUS).map(drop);
    }
    let mut machines = vec![
        &qemu::VIRT,
        &qemu::VIRT_V3,
        &qemu::VIRT_EL2,
        &qemu::VIRT_EL2_V3,
    ];
    match hvf_host() {
        Ok(()) => machines.extend([&qemu::HVF_V3, &qemu::HVF_V2]),
        Err(why) => println!("smp-probe: HVF skipped: {why}"),
    }
    for m in machines {
        init_tests_on(m, false, SMP_CPUS)?;
    }
    init_tests_in(Variant::SmpChecks, &qemu::VIRT_V3, false, SMP_CPUS)?;
    smp_check::idle_probe(SMP_CPUS)?;
    smp_test_breaks()
}

/// The two breaks of the test init itself on four CPUs: the time of the notify read after the thread
/// is back in receive must fail the drain check of the place test in every round, and the timer of a
/// wait channel at the level of its receiver (not above init) must fail the test of the firing.
fn smp_test_breaks() -> Result<(), String> {
    for (name, programs, test, what) in [
        (
            "boot-test-place-late.img",
            &TEST_PLACE_LATE_PROGRAMS,
            "smp_thread_place_follows_a_thread_across_cpus",
            "the time of the notify read after the wake",
        ),
        (
            "boot-test-timer-low.img",
            &TEST_TIMER_LOW_PROGRAMS,
            "wait_channel_timer_fires_at_its_level",
            "the timer of a wait channel at the level of its receiver",
        ),
    ] {
        let a = probe_kernel(programs)?;
        let image = build_boot_image(name, programs, TEST_PROFILE)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, SMP_TEST_TIMEOUT, None, &a.elf)?;
        let r = qemu::parse_report(&o.lines);
        if !r.failed.iter().any(|(n, _)| n == test) {
            return Err(format!(
                "the test init with {what} did not fail {test}: failed {:?}",
                r.failed
            ));
        }
        println!("smp test break: with {what}, {test} fails, as it must");
    }
    smp_hang_break()
}

/// A guest that never ends is red: the test init with `break-test-hang` spins before its first test,
/// and the run is cut at its limit and judged as every run of the test init is.
fn smp_hang_break() -> Result<(), String> {
    let a = probe_kernel(&TEST_HANG_PROGRAMS)?;
    let image = build_boot_image("boot-test-hang.img", &TEST_HANG_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, HANG_BREAK_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    match qemu::counted_verdict(&o, &r, Some(0)) {
        Err(why) if why.contains("QEMU timed out") => {
            println!("smp test break: a test init that hangs is cut and fails, as it must");
            Ok(())
        }
        other => Err(format!(
            "the test init that hangs was not cut at its limit: {other:?}"
        )),
    }
}

/// `cargo xtask smp-left-out`: a machine with eight CPUs more than the kernel
/// takes (GICv3, 40 CPUs): the boot says that eight are left out, the 32
/// report, and the shell connects.
fn smp_left_out() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let mut cmd = qemu::command(&qemu::VIRT_V3, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", "40"]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    let has = |p: &str| o.lines.iter().any(|l| l.starts_with(p));
    if !has("smp        8 CPUs left out, past the count the kernel and its GIC take") {
        return Err("the boot did not say that eight CPUs were left out".into());
    }
    if !has("cpu 31      MPIDR ") || has("cpu 32      MPIDR ") {
        return Err("the boot report does not stop at CPU 31".into());
    }
    println!("smp boot with 40 CPUs: 32 up, eight left out, ok");
    Ok(())
}

/// `cargo xtask smp-split-redist`: four CPUs whose redistributor frames lie in two regions of
/// the device tree, named in either order: all four come up and pass the SGI probe, and the boot
/// names both regions. With the upper region first the boot CPU's frame is in the second.
fn smp_split_redist() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    for swapped in [false, true] {
        let mut cmd = qemu::command(&qemu::VIRT_V3, &a.image, Some(&a.boot_image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        let tree = smp_check::split_redistributor_tree(&cmd, swapped)?;
        cmd.arg("-dtb").arg(tree);
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
        qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
        smp_report(&o.lines, SMP_CPUS)?;
        // QEMU's frames start at 0x80a0000; the second region starts two frames further.
        let further = if swapped { 0x80a0000u64 } else { 0x80e0000 };
        qemu::expect_line(
            &o,
            &format!("gic        v3 further redistributor {further:#x}"),
        )?;
        println!("smp boot with two redistributor regions, swapped {swapped}: ok");
    }
    Ok(())
}

/// The CPUs of `smp-32`: all the kernel takes.
const ALL_CPUS_RUN: usize = 32;

/// The kernel tests of `variant` on every CPU the kernel takes (GICv3): the
/// boot reaches them all, and every pair of them exchanges an SGI.
fn run_on_all_cpus(half: Variant, stop: Option<&str>) -> Result<qemu::Outcome, String> {
    let a = build(half)?;
    let mut cmd = qemu::command(&qemu::VIRT_V3, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &ALL_CPUS_RUN.to_string()]);
    cmd.args(qemu::HEADLESS);
    // Every CPU is a thread of the host: the run takes several times as long
    // as one CPU.
    run_until(cmd, TEST_TIMEOUT * 4, stop, &a.elf)
}

fn verdict_on_all_cpus(o: &qemu::Outcome) -> Result<(), String> {
    let r = qemu::parse_report(&o.lines);
    qemu::counted_verdict(o, &r, None)?;
    let pairs = ALL_CPUS_RUN * (ALL_CPUS_RUN - 1);
    qemu::expect_line(
        o,
        &format!("sgi        {ALL_CPUS_RUN} CPUs, all {pairs} pairs: ping and pong ok"),
    )?;
    Ok(())
}

fn smp_32() -> Result<(), String> {
    for half in std::iter::once(Variant::Test).chain(Variant::Test.el0_half()) {
        verdict_on_all_cpus(&run_on_all_cpus(half, None)?)?;
    }
    println!("smp-32: the kernel tests pass on 32 CPUs");
    // Each break is caught by the check that is there for it, failing in its
    // own words; the run ends at that line. A run that hangs or dies before
    // it does not count.
    for (half, what, failure) in [
        (
            Variant::TestRedistWindow,
            "a redistributor window of 8 CPUs",
            "TEST other_cpus_have_stacks_only_when_present FAIL not one stack to each other CPU",
        ),
        (
            Variant::TestCpuTopBit,
            "a walk that drops the highest CPU",
            "TEST a_request_that_queues_lifts_a_demoted_server_of_another_cpu FAIL \
             a request at 40 that queued did not lift the server of another CPU",
        ),
        (
            Variant::TestWaitTopBitEl0,
            "a wait that never rings the highest CPU",
            "TEST a_wait_for_the_highest_cpu_alone_is_reached FAIL \
             the highest CPU alone did not pass a wait that named it",
        ),
    ] {
        let o = run_on_all_cpus(half, Some(failure))?;
        if half == Variant::TestRedistWindow {
            qemu::expect_line(
                &o,
                "smp        16 CPUs left out, with no redistributor frame",
            )?;
        }
        qemu::expect_line(&o, failure).map_err(|why| format!("{what} was not caught: {why}"))?;
        println!("smp-32: {what} is caught: {failure}");
    }
    Ok(())
}

/// `cargo xtask smp-cpu-on`: PSCI refuses CPU_ON for the third CPU of four
/// (a kernel built with `cpu-on-refused`): the boot says so, goes on with
/// three CPUs, all of which report, the SGI probe runs on three, and the
/// shell connects.
fn smp_cpu_on() -> Result<(), String> {
    let a = build(Variant::CpuOnRefused)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, Some(SHELL_CONNECTED), &a.elf)?;
    qemu::expect_stopped_on(&o, SHELL_CONNECTED)?;
    let has = |p: &str| o.lines.iter().any(|l| l.starts_with(p));
    if !has("smp        CPU_ON of MPIDR 0x2 refused: Some(-2); going on with the CPUs that are up")
    {
        return Err("the boot did not say that CPU_ON was refused".into());
    }
    for n in 0..3 {
        if !has(&format!("cpu {n}      MPIDR ")) {
            return Err(format!("the boot report has no line of CPU {n}"));
        }
    }
    if has("cpu 3      MPIDR ") {
        return Err("a fourth CPU reports after a refusal".into());
    }
    if !o
        .lines
        .iter()
        .any(|l| l == "sgi        3 CPUs, all 6 pairs: ping and pong ok")
    {
        return Err("the SGI probe did not run on three CPUs".into());
    }
    println!("smp boot with CPU_ON refused for one CPU: three CPUs, ok");
    Ok(())
}

/// A check that fails on CPU 1 (a kernel built with `cpu1-check-probe`) must
/// say so with the backtrace of CPU 1's own stack: the report of a check names
/// no place of its own, so the frames are all the place there is.
fn smp_cpu_check() -> Result<(), String> {
    let a = build(Variant::CpuCheckProbe)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_not_timed_out(&o)?;
    qemu::expect_marker(&o, "KERNEL PANIC: probe: a check fails on CPU 1 (line ")?;
    let frames = qemu::backtrace_addresses(&o.lines);
    if frames.len() < 2 {
        return Err(format!(
            "the backtrace of CPU 1 has {} frames, wanted 2 or more: {:?}",
            frames.len(),
            o.lines
        ));
    }
    println!(
        "check failure on CPU 1: {} frames of its own stack, ok",
        frames.len()
    );
    Ok(())
}

/// Runs the probe kernel of `variant` on four CPUs: every CPU writes `CON_LINES` lines at
/// once in three phases (A: the kernel has the port, B: a device window covers it, C: the
/// window is gone) and the machine powers off.
fn console_run(variant: Variant) -> Result<qemu::Outcome, String> {
    let a = build(variant)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
    qemu::expect_not_timed_out(&o)?;
    Ok(o)
}

/// Lines each CPU writes in a phase of the kernel's `console-probe`.
const CON_LINES: usize = 100;

/// The lines of one phase `letter` in `lines`: `smp con P C NN` and `x` up to 63 bytes
/// are whole; Err names a line that has the marker and is not, or a count that is not
/// `want`.
fn console_phase(lines: &[String], letter: char, want: usize) -> Result<(), String> {
    let marker = format!("smp con {letter} ");
    let whole = |l: &&String| {
        let b = l.as_bytes();
        let n = marker.len();
        l.len() == 63
            && l.starts_with(&marker)
            && b[n].is_ascii_digit()
            && b[n + 1] == b' '
            && b[n + 2].is_ascii_digit()
            && b[n + 3].is_ascii_digit()
            && b[n + 4] == b' '
            && b[n + 5..].iter().all(|&c| c == b'x')
    };
    let found = lines.iter().filter(whole).count();
    let torn: Vec<_> = lines
        .iter()
        .filter(|l| l.contains(marker.trim_end()) && !whole(l))
        .take(3)
        .collect();
    if found != want || !torn.is_empty() {
        return Err(format!(
            "phase {letter}: {found} whole lines, {want} wanted; torn: {torn:?}"
        ));
    }
    Ok(())
}

/// The checks of the three phases of a run of the probe of the console.
fn console_check(o: &qemu::Outcome) -> Result<(), String> {
    let all = SMP_CPUS * CON_LINES;
    console_phase(&o.lines, 'A', all)?;
    // A window covers the port: the driver's, here none, is its only writer.
    console_phase(&o.lines, 'B', 0)?;
    console_phase(&o.lines, 'C', all)
}

/// `cargo xtask smp-console` (#948): four CPUs write whole lines at once, each line
/// comes whole on the port with no driver and after a device window went, and no line of
/// the kernel reaches the port while a window covers it; the kernel with no lock on the
/// port (`break-port-lock`) must fail the check.
fn smp_console() -> Result<(), String> {
    let o = console_run(Variant::ConsoleProbe)?;
    qemu::expect_marker(&o, "smp con done")?;
    console_check(&o)?;
    println!(
        "smp console: {} lines of {SMP_CPUS} CPUs came whole in two phases, none behind the window",
        2 * SMP_CPUS * CON_LINES
    );
    // The tear is a matter of timing: the kernel without the lock is run again
    // until a run shows it, up to a few times.
    for _ in 0..SMP_ASID_TRIES {
        let o = console_run(Variant::ConsoleNoPortLock)?;
        qemu::expect_marker(&o, "smp con done")?;
        if let Err(why) = console_check(&o) {
            println!("smp console: the kernel with no lock on the port is caught: {why}");
            return Ok(());
        }
    }
    Err("the kernel with no lock on the port passed the probe of the console".into())
}

/// `cargo xtask smp-window`: the test init on four CPUs with a kernel that
/// holds the end of the client of one test until its reply is posted and
/// keeps the command of that reply from going out for 20 ms: the client's
/// CPU ends the client in the window, and the kernel says so.
fn smp_window() -> Result<(), String> {
    init_tests_in(Variant::WindowProbe, &qemu::VIRT, false, SMP_CPUS)?;
    smp_window_break(
        Variant::WindowNoBlockCheck,
        "the look under OBJ before a receive or a send waits",
        |_, r| {
            [
                "smp_request_before_a_receive_waits_ends_it",
                "smp_request_before_a_send_waits_ends_it",
            ]
            .iter()
            .all(|t| r.failed.iter().any(|(name, _)| name == t))
        },
    )?;
    smp_window_break(
        Variant::WindowBreakOneSection,
        "one section from the look at a queue to the take of its request (a receive that gives OBJ back between them)",
        |o, _| {
            o.lines
                .iter()
                .any(|l| l.contains("OBJ was given back between the look at a queue and the take"))
        },
    )?;
    smp_window_break(
        Variant::WindowNoAliveCheck,
        "the second look at the life of a process after the icache of a mem_map RX",
        |o, r| {
            r.failed
                .iter()
                .any(|(name, _)| name == "smp_exec_map_of_a_process_killed_meanwhile_fails")
                || o.lines
                    .iter()
                    .any(|l| l.contains("a process is used after its address space went"))
        },
    )?;
    smp_window_break(
        Variant::WindowNoSpawnCheck,
        "the second look at x3, x5 and the life of the caller of a process_create after the gap between its sections",
        |o, r| {
            o.lines.iter().any(|l| {
                l.contains("the start channel's handle went on the way")
                    || l.contains("a handle went into the table of a process that ended")
            }) || r.failed.iter().any(|(name, _)| {
                name.starts_with("smp_spawn_") && name.ends_with("_meanwhile_fails")
            })
        },
    )?;
    smp_idle_bell()
}

/// The pairs of the probe of the bell (tests/init/src/smp.rs, `idle_bell_pairs`).
/// The line of the first test of the smp group.
const SMP_FIRST_LINE: &str = "smp: 4 CPUs, threads ran together on every CPU";
const IDLE_PAIRS_BEGIN: &str = "smp idle bell  pairs begin";
const IDLE_PAIRS_DONE: &str = "smp idle bell  pairs done";
const IDLE_IRQ_DONE: &str = "smp idle bell  interrupt rounds done";
/// The pairs take 2 to 3 s on a quiet host; a lost wake-up leaves the call for good, and the run is
/// cut 20 s after they began.
const IDLE_PAIRS: qemu::Stage<'static> = qemu::Stage {
    after: IDLE_PAIRS_BEGIN,
    until: IDLE_PAIRS_DONE,
    within: Duration::from_secs(20),
};
/// The same pairs of a sound kernel, which a loaded host stretched to 20 s: a lost wake-up still ends
/// the run, and a slow host has three times that.
const SOUND_PAIRS: qemu::Stage<'static> = qemu::Stage {
    after: IDLE_PAIRS_BEGIN,
    until: IDLE_PAIRS_DONE,
    within: Duration::from_secs(60),
};
/// The whole test init of a probe kernel that runs the pairs: 20 to 30 s on a quiet host, and more
/// than 60 s on one that lowers its clock. The limit of the pairs finds the hang, so this one leaves
/// a slow host room.
const PAIRS_BOOT_TIMEOUT: Duration = Duration::from_secs(180);
/// The limit of the whole test init on several CPUs, a guard against a hang: 35 to 51 s on a
/// runner of ci, and past 60 s there on a slow one.
const SMP_TEST_TIMEOUT: Duration = Duration::from_secs(180);
/// The limit of the run of `break-test-hang`, whose guest says nothing from its first test on.
const HANG_BREAK_TIMEOUT: Duration = Duration::from_secs(20);
/// The test of the place of a thread with a break, which runs before the pairs.
const PLACE_BREAK_TEST: &str = "smp_thread_place_shows_a_wake_up_a_break_lost";
/// The line of the rounds of the place test on a sound kernel (tests/init/src/smp.rs).
const PLACE_ROUNDS_LINE: &str = "smp place: 1000 rounds, ";
const IDLE_IRQ_LINE: &str = "idle poll  an interrupt was pending at the end of the window";
/// The windows of the rounds of the test of the interrupt that may end with an interrupt pending in the
/// kernel that reads ISR_EL1 every turn: it arrives in the last turn.
const IDLE_IRQ_NOISE: usize = 2;

/// The line of the probe kernel at the end of the watch: the quiet windows it judged and those that
/// met a stall of the host between the last look at the interrupt and the look after the window
/// (`kcore::idlepoll::SPAN_MAX`), which count for nothing.
const IDLE_WINDOWS_PREFIX: &str = "idle poll  windows judged ";
/// The most of the judged windows that may be stalls, in percent: past it a kernel that lengthens
/// every window would hide behind the filter, and the host is too loaded to judge.
const IDLE_STALL_PERCENT: u64 = 5;

/// The windows judged and the windows stalled, from the line the probe kernel prints at the end of
/// the watch.
fn window_counts(lines: &[String]) -> Option<(u64, u64)> {
    let rest = lines
        .iter()
        .find_map(|l| l.strip_prefix(IDLE_WINDOWS_PREFIX))?;
    let (judged, stalled) = rest.split_once(", stalled ")?;
    Some((judged.trim().parse().ok()?, stalled.trim().parse().ok()?))
}

/// The guard of the filter: more than `IDLE_STALL_PERCENT` of the windows filtered as stalls (with
/// more than `IDLE_IRQ_NOISE` of them, since a run on a quiet host judges a few dozen windows), or no
/// window judged, fails the run (marked as a timing failure, which runs again alone), so that a
/// bug that lengthens every window cannot go unseen behind it.
fn check_stalls(judged: u64, stalled: u64) -> Result<(), String> {
    if judged == 0 {
        return Err(format!(
            "{}the probe kernel judged no window of the poll",
            ci::TIMING_MARK
        ));
    }
    if stalled > IDLE_IRQ_NOISE as u64 && stalled * 100 > judged * IDLE_STALL_PERCENT {
        return Err(format!(
            "{}{stalled} of {judged} windows of the poll met a stall of the host between the looks (limit {IDLE_STALL_PERCENT} percent): the run judges nothing",
            ci::TIMING_MARK
        ));
    }
    Ok(())
}

/// The count of the stalls of a run of a probe kernel, printed on its own line; with `guard` the
/// share of them is checked too (the run of the sound kernel, where the filter is the whole
/// gate: the run of a kernel with a break proves itself by its late windows, hundreds against a
/// limit of two, and its windows are longer, so its share of stalls says nothing).
fn report_stalls(lines: &[String], guard: bool) -> Result<(), String> {
    let Some((judged, stalled)) = window_counts(lines) else {
        return Err("the probe kernel printed no line of the windows it judged".into());
    };
    println!(
        "smp idle bell: {stalled} of {judged} windows of the poll met a stall of the host (not counted)"
    );
    if guard {
        check_stalls(judged, stalled)
    } else {
        Ok(())
    }
}

/// The windows that ended with an interrupt pending while the test of the
/// pairs and the interrupt ran (the probe kernel prints the line from the arm of the pairs to the end of the interrupt test).
fn late_windows(lines: &[String]) -> usize {
    lines.iter().filter(|l| *l == IDLE_IRQ_LINE).count()
}

/// The probe of the bell and the poll of the idle loop on four CPUs (kernel
/// features `idle-probe` and the three `break-idle-*`): the kernel that
/// polls with a window of 1 ms passes the whole test init, 20 000 pairs of
/// requests and replies between idle CPUs among them, and ends the window
/// at the interrupt of a timer; each kernel with a break is caught.
fn smp_idle_bell() -> Result<(), String> {
    init_tests_in(Variant::IdleProbe, &qemu::VIRT, false, SMP_CPUS)?;
    let (bell, drain, irq) = (
        Variant::IdleNoBell,
        Variant::IdleNoDrain,
        Variant::IdleNoIrq,
    );
    for (variant, what, number) in [
        (bell, "the bell as one step with the look at POLLING", 2),
        (drain, "the drain of the queues after a bell", 1),
    ] {
        let o = idle_probe_runs(variant)?;
        place_shows_the_break(&o, what, number)?;
        // A lost wake-up leaves a call for good: the run hangs until the cut,
        // the kernel does not stop, the tests of the stage began, and the
        // pairs did not end. A panic or an exit of init is another failure.
        let began = o.lines.iter().any(|l| l == SMP_FIRST_LINE);
        let done = o.lines.iter().any(|l| l == IDLE_PAIRS_DONE);
        let stopped = o
            .lines
            .iter()
            .any(|l| l.contains("KERNEL PANIC") || l.contains("init exited"));
        if !(o.timed_out && began && !done && !stopped) {
            return Err(format!(
                "the kernel without {what} did not hang in a call: timed out {}, the smp tests began {began}, the pairs ended {done}, the kernel stopped {stopped}",
                o.timed_out
            ));
        }
        println!("smp idle bell: the kernel without {what} is caught: a call hangs");
    }
    let o = idle_probe_runs(irq)?;
    let late = late_windows(&o.lines);
    if late <= IDLE_IRQ_NOISE {
        return Err(format!(
            "no probe caught the kernel without the look at ISR_EL1 in the window: {late} windows ended with an interrupt pending"
        ));
    }
    println!(
        "smp idle bell: the kernel without the look at ISR_EL1 is caught: {late} windows of the pairs and the rounds ended with an interrupt pending"
    );
    report_stalls(&o.lines, false)?;
    Ok(())
}

/// The test of the place of a thread (tests/init/src/smp.rs, `thread_place_shows_a_lost_wake_up`)
/// runs before the pairs in the kernel with a break: it passed, and its line says the wake-up of
/// break `number` was lost and shown by object_info THREAD_PLACE.
fn place_shows_the_break(o: &qemu::Outcome, what: &str, number: u32) -> Result<(), String> {
    let r = qemu::parse_report(&o.lines);
    if !r.passed.iter().any(|n| n == PLACE_BREAK_TEST) {
        return Err(format!(
            "the test of the place of a thread did not pass in the kernel without {what}: failed {:?}",
            r.failed
        ));
    }
    let say = format!("of the break {number}: state ");
    let Some(line) = o
        .lines
        .iter()
        .find(|l| l.starts_with("smp place: attempt ") && l.contains(&say))
    else {
        return Err(format!(
            "THREAD_PLACE showed no lost wake-up in the kernel without {what}"
        ));
    };
    println!("smp idle bell: the kernel without {what} is shown by THREAD_PLACE: {line}");
    Ok(())
}

/// The runs of the kernel of `variant` until one reaches the pairs: a run
/// where the service of the pairs did not start in time (a loaded host held a
/// virtual CPU) never armed the break and shows nothing about the kernel, so
/// it is made again, up to three times.
fn idle_probe_runs(variant: Variant) -> Result<qemu::Outcome, String> {
    const RUNS: usize = 3;
    for run in 1..=RUNS {
        let o = idle_probe_run(variant)?;
        if o.lines.iter().any(|l| l == IDLE_PAIRS_BEGIN) {
            return Ok(o);
        }
        println!("smp idle bell: run {run} of {RUNS} never began the pairs, made again");
    }
    Err(format!(
        "{variant:?} never began the pairs in {RUNS} runs: the service of the pairs did not start"
    ))
}

/// The kernel of `variant` with the test init on four CPUs; a run cut at
/// 20 s after the pairs begin (a lost wake-up leaves the call for good).
fn idle_probe_run(variant: Variant) -> Result<qemu::Outcome, String> {
    let a = build(variant)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = qemu::run_until_staged(
        cmd,
        PAIRS_BOOT_TIMEOUT,
        Some(IDLE_IRQ_DONE),
        Some(IDLE_PAIRS),
    )?;
    symbolize::backtrace(&o.lines, &a.elf);
    Ok(o)
}

/// The probe kernel of `variant`, which lacks one check of the window probe,
/// on four CPUs: `caught` says whether the run shows what the check is for
/// (the probes of the check fail, or the kernel stops at its assertion).
fn smp_window_break(
    variant: Variant,
    what: &str,
    caught: impl Fn(&qemu::Outcome, &qemu::TestReport) -> bool,
) -> Result<(), String> {
    let a = build(variant)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
    cmd.args(["-smp", &SMP_CPUS.to_string()]);
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, SMP_TEST_TIMEOUT, None, &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    if !caught(&o, &r) {
        // Whether a kernel with its break is caught depends on the race meeting the window
        // (stafeto#619); the 4-CPU run of the sound kernel before it is a fault when it fails.
        return Err(format!(
            "{}no probe caught the kernel without {what}: the run failed {:?}, counted {:?}",
            ci::TIMING_MARK,
            r.failed,
            r.done
        ));
    }
    println!(
        "smp window: the kernel without {what} is caught: failed {:?}, counted {:?}",
        r.failed.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(),
        r.done
    );
    Ok(())
}

/// `cargo xtask smp-asid [probe|breaks]` (SMP stage 5): the test init on four CPUs with the
/// ASID squeezed to 4 bits, so that processes on four CPUs make a new
/// generation every dozen switches: the kernel says 64 generations began and
/// every test passes, on the TCG machine and, on Apple silicon, under HVF.
/// Then the kernels with a deliberate break each must fail the probe that
/// exists for it: under HVF the three breaks of the ASIDs (the TLB of TCG
/// drops everything when the ASID changes and hides them), under TCG the unmap
/// whose TLBI stays on its CPU (HVF broadcasts the local TLBI too, so it
/// hides that one).
/// The kernel that frees an ASID before every CPU left the tables (the CPUs
/// never leave them) is caught on both: it stops at the first process whose
/// tables a CPU still holds.
fn smp_asid(only: Option<&str>) -> Result<(), String> {
    let hvf = hvf_host();
    let mut machines = vec![&qemu::VIRT];
    match &hvf {
        Ok(()) => machines.push(&qemu::HVF_V3),
        Err(why) => println!("smp-asid: HVF skipped: {why}"),
    }
    if only != Some("breaks") {
        for m in machines {
            init_tests_retrying(Variant::AsidProbe, m)?;
        }
    }
    if only == Some("probe") {
        return Ok(());
    }
    // Each row is caught by its words alone (stafeto#1255): a slow machine ends a run at its
    // limit, and under HVF one test fails with the sound kernel (qemu::HOLE_TEST).
    let breaks: [(Variant, &qemu::Machine, &str, AsidProof); 6] = [
        (
            Variant::UnmapLocal,
            &qemu::VIRT,
            "unmap",
            AsidProof::stop(&["TEST smp_unmap_reaches_a_thread_on_another_cpu FAIL"]),
        ),
        (
            Variant::AsidNoReserved,
            &qemu::HVF_V3,
            "reserved ASID",
            AsidProof::stop(&["released while free"]),
        ),
        (
            Variant::AsidNoFlush,
            &qemu::HVF_V3,
            "deferred flush",
            AsidProof::pages(),
        ),
        (
            Variant::AsidNoAside,
            &qemu::HVF_V3,
            "aside1is",
            AsidProof::pages(),
        ),
        (
            Variant::AsidEarly,
            &qemu::VIRT,
            "the period before aside1is",
            AsidProof::stop(&[ASID_HELD]),
        ),
        (
            Variant::AsidEarly,
            &qemu::HVF_V3,
            "the period before aside1is",
            AsidProof::stop(&[ASID_HELD]),
        ),
    ];
    for (variant, m, what, proof) in breaks {
        if m.is_hvf() && hvf.is_err() {
            continue;
        }
        smp_asid_break(variant, m, what, &proof)?;
    }
    Ok(())
}

/// The words of the kernel that stops on tables a CPU still holds.
const ASID_HELD: &str = "still holds the tables of a space whose ASID goes";

/// What the run of a break of `smp_asid` has to say.
struct AsidProof {
    /// A line of the run that holds one of these catches the break.
    words: &'static [&'static str],
    /// The test the words come from, when a run may stop before its verdict and says nothing
    /// then: without the deferred flush or `aside1is` init reads stale translations too, and
    /// the kernel stops on the fault of init in some runs before the test ends.
    test: Option<&'static str>,
}

/// What a run of a break of `smp_asid` shows.
#[derive(Debug, PartialEq)]
enum AsidRun {
    /// The line with the words of the proof.
    Caught(String),
    /// The run ended before anything could say the words.
    Again,
    Missed,
}

impl AsidProof {
    /// Words that no run stops short of: a test's line, or the kernel's as it stops.
    fn stop(words: &'static [&'static str]) -> Self {
        AsidProof { words, test: None }
    }

    /// The test of the pages of processes across generations, with each of its three reasons: a
    /// child reads another one's page, or ends before it asks for its start data or some other
    /// way on a stale translation of its own code.
    fn pages() -> Self {
        AsidProof {
            words: &[
                "TEST smp_processes_keep_their_pages_across_asid_generations FAIL a process read the page of another one under its ASID",
                "TEST smp_processes_keep_their_pages_across_asid_generations FAIL the child did not ask for its start data",
                "TEST smp_processes_keep_their_pages_across_asid_generations FAIL a child of the ASID probe ended some other way",
                // The test of an ended process runs later and meets the same numbers; a run
                // may show the break there alone (without `aside1is` on HVF).
                "TEST smp_asid_of_a_process_that_ended_is_clean_on_every_cpu FAIL a process read the page of one that ended with its ASID active on another CPU",
                "TEST smp_asid_of_a_process_that_ended_is_clean_on_every_cpu FAIL a child of the ASID probe ended some other way",
                "TEST smp_asid_of_a_process_that_ended_is_clean_on_every_cpu FAIL the child did not ask for its start data",
            ],
            test: Some("smp_processes_keep_their_pages_across_asid_generations"),
        }
    }

    fn judge(&self, lines: &[String]) -> AsidRun {
        if let Some(line) = lines
            .iter()
            .find(|l| self.words.iter().any(|w| l.contains(w)))
        {
            return AsidRun::Caught(line.clone());
        }
        // The probe kernel that lets an ASID go while a CPU holds the tables stops at the first
        // process that ends so, which may be before the probes began.
        let reached = lines.iter().any(|l| l == "smp: the ASID probe starts")
            || lines.iter().any(|l| l.contains(ASID_HELD))
            || qemu::parse_report(lines).done.is_some();
        let silent = self.test.is_some_and(|test| {
            let line = format!("TEST {test} ");
            !lines.iter().any(|l| l.starts_with(&line))
        });
        // A kernel whose break lets two processes share an ASID may fault init on a stale
        // translation before anything says the words (3 of 40 runs on HVF without the reserved
        // ASID). Such a run says nothing either way.
        let init_fell = lines
            .iter()
            .any(|l| l.contains("init terminated by a fault"));
        if !reached || silent || init_fell {
            AsidRun::Again
        } else {
            AsidRun::Missed
        }
    }
}

/// The test init on `m` with `variant`'s kernel, which has one deliberate
/// break: Ok when a run says the words of `proof`, Err when a run ends
/// without them after it could have said them. A run that stops earlier says
/// nothing and is repeated: before the probes began (the flake of the stage 4
/// test of a boost under HVF, which stops the kernel in about one run in ten,
/// also without the stage 5 change), before the verdict of the test of
/// `proof`, or with a fault of init.
fn smp_asid_break(
    variant: Variant,
    m: &qemu::Machine,
    what: &str,
    proof: &AsidProof,
) -> Result<(), String> {
    let a = build(variant)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    for _ in 0..SMP_ASID_BREAK_TRIES {
        let mut cmd = qemu::command(m, &a.image, Some(&image));
        cmd.args(["-smp", &SMP_CPUS.to_string()]);
        cmd.args(qemu::HEADLESS);
        let o = if m.is_hvf() {
            run_until(cmd, TEST_TIMEOUT, None, &a.elf)?
        } else {
            // The run ends at the line of the proof, so its limit only guards against a hang.
            qemu::run_until_found(cmd, SMP_TEST_TIMEOUT, proof.words[0], |_| false)?
        };
        match proof.judge(&o.lines) {
            AsidRun::Caught(line) => {
                println!(
                    "smp asid: the kernel without {what} is caught on {}: {line:?}",
                    m.name
                );
                return Ok(());
            }
            AsidRun::Again => {
                println!("smp asid: a run stopped before its proof could come, again");
            }
            AsidRun::Missed => {
                return Err(format!(
                    "no {:?} from the kernel without {what} on {}: the run failed {:?}",
                    proof.words,
                    m.name,
                    qemu::parse_report(&o.lines).failed
                ));
            }
        }
    }
    Err(format!(
        "the kernel without {what} on {} stopped before its proof in each of {SMP_ASID_BREAK_TRIES} runs",
        m.name
    ))
}

/// How often `smp_asid` repeats a run that stops before its probes.
const SMP_ASID_TRIES: usize = 4;

/// How often `smp_asid_break` repeats a run that says nothing. Of 20 runs on HVF without the
/// deferred flush the test of the pages gave its verdict in 7, so 24 runs miss it once in some
/// thirty thousand; a run that stops early takes 2 s.
const SMP_ASID_BREAK_TRIES: usize = 24;

/// `init_tests_in` that repeats a run which stops before the probes began,
/// as `smp_asid_break` does: the stage 4 flake under HVF.
fn init_tests_retrying(variant: Variant, m: &qemu::Machine) -> Result<usize, String> {
    let mut last = String::new();
    for _ in 0..SMP_ASID_TRIES {
        match init_tests_in(variant, m, false, SMP_CPUS) {
            Ok(n) => return Ok(n),
            Err(e) if m.is_hvf() && e.contains("counting None") => {
                println!("smp asid: a run on {} stopped early, again: {e}", m.name);
                last = e;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// `init_tests` with `cpus` CPUs: with more than one, the lines of the tests
/// of SMP stage 4 must be there.
fn init_tests_on(m: &qemu::Machine, icount: bool, cpus: usize) -> Result<usize, String> {
    init_tests_in(Variant::Normal, m, icount, cpus)
}

/// `init_tests_on` with the kernel of `variant`.
fn init_tests_in(
    variant: Variant,
    m: &qemu::Machine,
    icount: bool,
    cpus: usize,
) -> Result<usize, String> {
    let a = build(variant)?;
    let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(m, &a.image, Some(&image));
    if cpus > 1 {
        cmd.args(["-smp", &cpus.to_string()]);
    }
    cmd.args(qemu::HEADLESS);
    if icount {
        cmd.args(qemu::ICOUNT);
    }
    let o = if matches!(variant, Variant::WindowProbe | Variant::IdleProbe) {
        let o = qemu::run_until_staged(cmd, PAIRS_BOOT_TIMEOUT, None, Some(SOUND_PAIRS))?;
        symbolize::backtrace(&o.lines, &a.elf);
        o
    } else {
        let limit = if cpus > 1 {
            SMP_TEST_TIMEOUT
        } else {
            TEST_TIMEOUT
        };
        run_until(cmd, limit, None, &a.elf)?
    };
    let r = qemu::parse_report(&o.lines);
    let hvf = m.is_hvf();
    if hvf {
        qemu::hvf_verdict(&o, &r)?;
    } else {
        qemu::counted_verdict(&o, &r, Some(0))?;
    }
    if icount && !hvf {
        check_upcall_window(m.name, &o.lines)?;
    }
    if r.total != Some(INIT_TESTS) {
        return Err(format!(
            "the test init has {:?} tests, {INIT_TESTS} expected",
            r.total
        ));
    }
    for line in TEST_INIT_LINES {
        qemu::expect_line(&o, line)?;
    }
    if cpus == SMP_CPUS {
        for line in SMP_PROBE_LINES {
            qemu::expect_line(&o, line)?;
        }
        // The rounds of the place test: a number of the lines of a run is no line to expect whole.
        let Some(place) = o.lines.iter().find(|l| l.starts_with(PLACE_ROUNDS_LINE)) else {
            return Err("the test init printed no line of the rounds of THREAD_PLACE".into());
        };
        println!("{place}");
        if let Some(latency) = o
            .lines
            .iter()
            .find(|l| l.starts_with("smp place: the notify to the drain, "))
        {
            println!("{latency}");
        }
        whole_lines_of_every_cpu(&o.lines, cpus)?;
        let waited = qemu::number_after(&o.lines, "smp: suspend waited ");
        let late = qemu::number_after(
            &o.lines,
            " us for the CPUs, a timer of this CPU woke its thread ",
        );
        let (Some(waited), Some(late)) = (waited, late) else {
            return Err("the test init printed no line of the wait of a suspension".into());
        };
        if variant == Variant::AsidProbe {
            qemu::expect_line(&o, "smp asid  generation 16 of narrow ASIDs began")?;
        }
        if variant == Variant::IdleProbe {
            for line in [IDLE_PAIRS_BEGIN, IDLE_PAIRS_DONE, IDLE_IRQ_DONE] {
                qemu::expect_line(&o, line)?;
            }
            let late = late_windows(&o.lines);
            if late > IDLE_IRQ_NOISE {
                return Err(format!(
                    "{late} windows of the poll of the probe kernel ended with an interrupt pending"
                ));
            }
            report_stalls(&o.lines, true)?;
        }
        if variant == Variant::WindowProbe {
            // CPU 1 came 20 ms late to its quiescent point: the suspension
            // waited for it, and this CPU ran the thread of a timer of 2 ms
            // meanwhile. The thread woke 2000 us plus `late` after the call
            // began, which must be well before the call returned: a wait
            // that holds the interrupts masked lets the thread run only
            // after the return. Measuring from the return keeps a stall of
            // the host out of the verdict.
            let before_return = waited.saturating_sub(2_000).saturating_sub(late);
            if waited < 15_000 || before_return < 5_000 {
                return Err(format!(
                    "the suspension waited {waited} us for a CPU held back for 20 ms, and a timer of the waiting CPU woke its thread {late} us after its deadline of 2000 us: the wait must be 15000 us or more and the thread must run 5000 us or more before the call returns (now {before_return} us)"
                ));
            }
            qemu::expect_line(
                &o,
                "smp window  a thread ended on its CPU between the post of its command and the flush",
            )?;
            qemu::expect_line(
                &o,
                "smp window  a boost of a thread that ended on its CPU was left alone",
            )?;
            qemu::expect_line(
                &o,
                "smp window  thread_info of a thread with its wake on the way gave Ready",
            )?;
            qemu::expect_line(
                &o,
                "smp window  20 mem_map calls, the most passes of the checks in one: 1",
            )?;
            qemu::expect_line(
                &o,
                "smp window  a process_create waited for a handle to be closed",
            )?;
            qemu::expect_line(
                &o,
                "smp window  a process_create waited for the end of its caller",
            )?;
        }
        if !o.lines.iter().any(|l| {
            l.starts_with("smp: ")
                && l.contains(" calls on 4 CPUs in ")
                && l.ends_with(" ms, each took OBJ")
        }) {
            return Err("the test init printed no line of the calls of 4 CPUs on OBJ".into());
        }
        if hvf {
            s5x_hvf(m.name, &o.lines, || {
                let a = build(variant)?;
                let image = build_boot_image("boot-test.img", &TEST_PROGRAMS, TEST_PROFILE)?;
                let mut cmd = qemu::command(m, &a.image, Some(&image));
                cmd.args(["-smp", &cpus.to_string()]);
                cmd.args(qemu::HEADLESS);
                Ok(run_until(cmd, TEST_TIMEOUT, None, &a.elf)?.lines)
            })?;
        }
        for start in [
            "smp: litmus MP ",
            "smp: litmus SB ",
            "smp: a thread at EL0 on CPU 1 ran ",
            "smp: signal to a thread at EL0 on CPU 1: median ",
            "smp: 20 mem_map calls while another CPU made ",
        ] {
            if let Some(line) = o.lines.iter().find(|l| l.starts_with(start)) {
                println!("{line}");
            } else {
                return Err(format!("the test init printed no line {start:?}"));
            }
        }
    }
    log_markers(&o)?;
    child_panic_comes_whole(&o.lines)?;
    let faults = o
        .lines
        .iter()
        .filter(|l| l.starts_with("process fault: "))
        .count();
    let made = test_init_faults(hvf, cpus);
    if faults != made {
        return Err(format!(
            "{faults} process fault lines; the test init makes {made}"
        ));
    }
    let ticks = qemu::number_after(&o.lines, "counter ticks of 10000 turns: ")
        .ok_or("the test init printed no loop time")?;
    if icount && !(20_000..=20_100).contains(&ticks) {
        return Err(format!(
            "{ticks} ticks for 10000 turns: the run is not under -icount"
        ));
    }
    let under = if icount { " under icount" } else { "" };
    println!("init tests{under} on {}: {} passed", m.name, r.passed.len());
    if icount {
        let ticks = ticks_of(&o.lines, "normal build", &NORMAL_BUILD_ROWS)?;
        println!(
            "normal build ticks on {}: {}",
            m.name,
            rows_of(&NORMAL_BUILD_ROWS, &ticks)
        );
        let room = guard_margin("normal build", &NORMAL_BUILD_ROWS, &ticks, "null", NULL_MAX)?;
        println!("null margin on {}: {room} of NULL_MAX {NULL_MAX}", m.name);
        if let Some(hint) = guard_lower_hint("NULL_MAX", room, NULL_SLACK, NULL_MAX, NULL_KEEP) {
            println!("{hint}");
        }
        let ticks = ticks_of(&o.lines, "log", &LOG_ROWS)?;
        println!("log ticks on {}: {}", m.name, rows_of(&LOG_ROWS, &ticks));
    }
    measure::record_as(m, &o.lines, if icount { measure::ICOUNT } else { "" });
    Ok(r.passed.len())
}

/// Lines each CPU writes in the test init's `smp_lines_of_every_cpu_come_whole`.
const WHOLE_LINES: usize = 40;

/// The test init's `smp_lines_of_every_cpu_come_whole` (#432, #436): each of
/// the `cpus` CPUs wrote WHOLE_LINES lines of 64 bytes at the same time, and
/// every one of them came whole, on a line of its own: `smp whole line CC NN `
/// and `x` up to 63 bytes. Bytes of two CPUs that mixed would leave fewer.
fn whole_lines_of_every_cpu(lines: &[String], cpus: usize) -> Result<(), String> {
    let whole = |l: &&String| {
        let b = l.as_bytes();
        l.len() == 63
            && l.starts_with("smp whole line ")
            && b[15].is_ascii_digit()
            && b[16].is_ascii_digit()
            && b[17] == b' '
            && b[18].is_ascii_digit()
            && b[19].is_ascii_digit()
            && b[20] == b' '
            && b[21..].iter().all(|&c| c == b'x')
    };
    let found = lines.iter().filter(whole).count();
    let want = cpus.min(4) * WHOLE_LINES;
    if found != want {
        let torn: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("smp whole line") && !whole(l))
            .take(3)
            .collect();
        return Err(format!(
            "{found} whole lines of the CPUs, {want} written; torn: {torn:?}"
        ));
    }
    println!("smp: {found} lines of {} CPUs came whole", cpus.min(4));
    Ok(())
}

/// Spec 3.2: the line the test init writes behind a window over the
/// console's page reaches no line of the port, and the one it writes once
/// the window went comes whole.
fn log_markers(o: &qemu::Outcome) -> Result<(), String> {
    if let Some(l) = o.lines.iter().find(|l| l.contains(LOG_BEHIND)) {
        return Err(format!("a line behind the window reached the port: {l}"));
    }
    qemu::expect_line(o, LOG_IN_FRONT)?;
    // A line longer than a record, written in tagged pieces while the kernel
    // holds the port: the normal kernel shows it as text, with no header on
    // the wire. The init tests run on the normal kernel only: on the one that
    // keeps the pieces (`keep-pieces`, the kernel of the probe images, where
    // `Untag` puts the lines back whole) this check fails, which pins the strip.
    if o.tagged > 0 {
        return Err(format!(
            "{} tagged pieces of long lines came on the port: the kernel did not strip their headers",
            o.tagged
        ));
    }
    qemu::expect_line(o, LOG_LONG)
}

/// The image of init's test table (spec 15.2): init built with
/// `table-test` and the test services (tests/svc), on the normal build of
/// the kernel, on machine `m`. The client `checker` runs its tests: each
/// of its SVC_TESTS passes once, then it ends, and xtask stops QEMU on
/// init's line of its end (qemu::counted_verdict of a run stopped on its
/// line, where no panic may come). Init's lines of the failures and of
/// the end of the client come whole
/// (`failure_lines_name_the_reason_and_the_pause`,
/// `a_client_that_ends_is_not_restarted`). Gives the number of tests that
/// passed.
fn svc_tests(m: &qemu::Machine) -> Result<usize, String> {
    let a = probe_kernel(&SVC_PROGRAMS)?;
    let image = build_boot_image("boot-svc.img", &SVC_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(m, &a.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, TEST_TIMEOUT, Some(CHECKER_END), &a.elf)?;
    let r = qemu::parse_report(&o.lines);
    qemu::counted_verdict(&o, &r, None)?;
    failure_lines_name_the_reason_and_the_pause(&o.lines)?;
    the_watchdog_names_the_level_it_kills_from(&o.lines)?;
    a_client_that_ends_is_not_restarted(&o)?;
    if r.total != Some(SVC_TESTS) {
        return Err(format!(
            "the checker has {:?} tests, {SVC_TESTS} expected",
            r.total
        ));
    }
    println!("service tests on {}: {} passed", m.name, r.passed.len());
    Ok(r.passed.len())
}

/// The service tests on an init built with `break-no-start-watch`: its watchdog arms at the
/// REGISTER of a service, so `mute`, which hangs before its REGISTER, is never found silent (spec
/// 13.4). The test `a_service_that_never_registers_is_killed` must not pass and init must print no
/// line of a silent `mute`; the tests before it pass, so that the run shows the break and no
/// broken image.
fn svc_break_start_watch() -> Result<(), String> {
    const TEST: &str = "a_service_that_never_registers_is_killed";
    let mut programs = SVC_PROGRAMS;
    programs[0].3 = &["table-test", "break-no-start-watch"];
    let programs: &'static [ImageProgram] = Box::leak(Box::new(programs));
    let kernel = probe_kernel(programs)?;
    let image = build_boot_image("boot-svc-no-start-watch.img", programs, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let output = run_until(cmd, TEST_TIMEOUT, Some(CHECKER_END), &kernel.elf)?;
    let report = qemu::parse_report(&output.lines);
    if report.passed.is_empty() {
        return Err("svc-break-start-watch: no test passed, the image did not run".to_owned());
    }
    if report.passed.iter().any(|name| name == TEST)
        || output
            .lines
            .iter()
            .any(|line| line.starts_with("init: mute went silent"))
    {
        return Err(format!(
            "svc-break-start-watch: {TEST} passed with no watchdog before the REGISTER"
        ));
    }
    println!(
        "svc-break-start-watch: mute is never found silent and {TEST} does not pass, as it must"
    );
    Ok(())
}

/// Spec 13.4, 16.2: init prints one line for each failure of `crash` of
/// its test table, with its reason, a fault at address 0 with the
/// syndrome and the address of the load, and its decision, those of
/// CRASH_DECISIONS in their order. The wait of `hog` for quota is no
/// failure: one line says that it waits, none that it ended or did not
/// load.
fn failure_lines_name_the_reason_and_the_pause(lines: &[String]) -> Result<(), String> {
    let crash: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("init: crash ended: "))
        .collect();
    if crash.len() != CRASH_DECISIONS.len() {
        return Err(format!(
            "{} lines of failures of crash, {} expected: {crash:?}",
            crash.len(),
            CRASH_DECISIONS.len()
        ));
    }
    let hex = |s: &str| u64::from_str_radix(s, 16).is_ok();
    for (line, decision) in crash.iter().zip(CRASH_DECISIONS) {
        let (reason, got) = line.split_once("; ").unwrap_or((line, ""));
        let fault = reason
            .strip_prefix("fault ESR=0x")
            .and_then(|r| r.split_once(" FAR=0x0 ELR=0x"))
            .is_some_and(|(esr, elr)| hex(esr) && hex(elr));
        if !fault || got != decision {
            return Err(format!(
                "init: crash ended: {line}: a fault at 0 and {decision:?} expected"
            ));
        }
    }
    let waits = lines
        .iter()
        .filter(|l| l.starts_with("init: hog waits for quota: needs "))
        .count();
    let failed = lines
        .iter()
        .find(|l| l.starts_with("init: hog ended") || l.starts_with("init: hog did not load"));
    match (waits, failed) {
        (1, None) => Ok(()),
        (_, Some(line)) => Err(format!("the wait of hog for quota failed it: {line}")),
        (n, None) => Err(format!("{n} lines of hog's wait for quota, one expected")),
    }
}

/// Spec 13.4, 16.2: init names the level its worker kills a silent
/// service from, one above the service's ceiling, and its decision: every
/// line of a silent service whole, in its order, and no other
/// (SILENT_KILLED).
fn the_watchdog_names_the_level_it_kills_from(lines: &[String]) -> Result<(), String> {
    let got: Vec<&str> = lines
        .iter()
        .map(String::as_str)
        .filter(|l| l.contains(" went silent, "))
        .collect();
    if got != SILENT_KILLED {
        return Err(format!(
            "the lines of silent services are {got:?}, {SILENT_KILLED:?} expected"
        ));
    }
    Ok(())
}

/// Spec 13.4: the client `checker`, whose policy is never, ends with code
/// 0 once its tests are done, and init does not start it again: the run
/// stopped on CHECKER_ENDED, its last line, with no panic before it.
fn a_client_that_ends_is_not_restarted(o: &qemu::Outcome) -> Result<(), String> {
    qemu::expect_stopped_on(o, CHECKER_ENDED)
}

/// Spec 13.4, 15.2: init refuses each table of REFUSED before it starts
/// anything. Its image, on the normal build of the kernel on VIRT, prints
/// the reason line whole and ends with init's exit with code 2, which the
/// kernel ends with a panic after it (qemu::expect_init_exit).
fn bad_tables_are_refused() -> Result<(), String> {
    for (name, programs, reason) in REFUSED {
        let image = build_boot_image(name, programs, TEST_PROFILE)?;
        let a = probe_kernel(programs)?;
        let mut cmd = qemu::command(&qemu::VIRT, &a.image, Some(&image));
        cmd.args(qemu::HEADLESS);
        let o = run_until(cmd, BOOT_TIMEOUT, None, &a.elf)?;
        qemu::expect_line(&o, reason)?;
        qemu::expect_init_exit(&o, "init: table refused: ", 2)?;
    }
    println!("bad tables refused: {} images", REFUSED.len());
    Ok(())
}

/// Spec 7.9: init's exit with abi::INIT_END_OFF powers the machine off
/// with one line and no panic, and QEMU exits with status 0 in time.
fn init_end_off() -> Result<(), String> {
    let kernel = probe_kernel(&END_OFF_PROGRAMS)?;
    let image = build_boot_image("boot-end-off.img", &END_OFF_PROGRAMS, TEST_PROFILE)?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(qemu::HEADLESS);
    let o = run_until(cmd, BOOT_TIMEOUT, None, &kernel.elf)?;
    qemu::expect_system_off(&o)?;
    println!("init end off: one line, no panic, powered off");
    Ok(())
}

/// Spec 7.9: init's exit with abi::INIT_END_RESET resets the machine with
/// one line and no panic. QEMU is not run with `-no-reboot`, so it boots
/// again: the probe waits for the line and the second banner, then quits
/// QEMU through the monitor.
fn init_end_reset() -> Result<(), String> {
    const WITHIN: Duration = Duration::from_secs(60);
    let kernel = probe_kernel(&END_RESET_PROGRAMS)?;
    let image = build_boot_image("boot-end-reset.img", &END_RESET_PROGRAMS, TEST_PROFILE)?;
    let scratch = gpu_probe::Scratch::new()?;
    let mut cmd = qemu::command(&qemu::VIRT, &kernel.image, Some(&image));
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = monitor::Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        run.expect_line("the reset line", |l| l == qemu::SYSTEM_RESET_LINE, WITHIN)?;
        run.expect_line("the second banner", qemu::is_banner, WITHIN)?;
        // QEMU ends with the command: the monitor's answer may never come.
        let _ = monitor.command("quit", Duration::from_secs(5));
        Ok::<(), String>(())
    })();
    let outcome = run.stop();
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    let verdict = qemu::expect_system_reset(&outcome.lines);
    driven.and(verdict)?;
    println!("init end reset: one line, no panic, a second boot");
    Ok(())
}

/// The power button (the decision of #435, step D): the kernel is booted with no firmware, so
/// QEMU `virt` routes the monitor's `system_powerdown` to pin 3 of its PL061 (with edk2 and ACPI
/// the machine has a GED device for the button and no PL061 at that address). The service
/// `power` takes the interrupt and asks init to stop the system: its line, init's lines of the
/// stop, `stafeto: system off`, no panic, and QEMU's status 0. It runs on the GICv2 machine and
/// on the GICv3 one; EC2 has a GICv3, but its line (39, level, a Graviton GIC) is covered only
/// by the run on EC2.
fn power_button(m: &qemu::Machine) -> Result<(), String> {
    power_button_on(m, Variant::Normal)
}

/// The probe of the power button on the kernel that leaves the `seen` cursor of the log rings
/// (`break-log-seen`): the end of the system prints again what the driver showed, and the probe
/// must reject it.
fn power_button_seen_break() -> Result<(), String> {
    let e = caught::probe(
        power_button_on(&qemu::VIRT, Variant::LogSeenBreak),
        "the kernel that leaves the seen cursor",
        "comes again before",
    )?;
    println!("power button seen break: caught by the probe ({e})");
    Ok(())
}

fn power_button_on(m: &qemu::Machine, variant: Variant) -> Result<(), String> {
    const WITHIN: Duration = Duration::from_secs(60);
    let kernel = build(variant)?;
    let image = build_boot_image(
        "boot-power-button.img",
        &POWER_BUTTON_PROGRAMS,
        TEST_PROFILE,
    )?;
    let scratch = gpu_probe::Scratch::new()?;
    let mut cmd = qemu::command(m, &kernel.image, Some(&image));
    // Two CPUs: the driver of the console may run on another CPU than init, and reads its ring
    // with a peek (the `seen` cursor of the ring).
    cmd.args(["-smp", "2"]);
    cmd.args(["-display", "none", "-serial", "stdio", "-monitor"]);
    cmd.arg(format!(
        "unix:{},server=on,wait=off",
        scratch.socket().display()
    ));
    let mut run = qemu::Run::start(cmd, qemu::Input::Null)?;
    let driven = (|| {
        let mut monitor = monitor::Monitor::connect(&scratch.socket(), Duration::from_secs(20))?;
        // The service has set the pin up and opened the line: a press before that is lost.
        run.expect_line(
            "the line of power",
            |l| l.contains("power: watching pin 3"),
            WITHIN,
        )?;
        monitor.command("system_powerdown", Duration::from_secs(10))?;
        Ok::<(), String>(())
    })();
    let outcome = run.exit_within(WITHIN);
    symbolize::backtrace(&outcome.lines, &kernel.elf);
    qemu::expect_system_off(&outcome)?;
    driven?;
    qemu::expect_in_order(
        &outcome.lines,
        &[
            "power: watching pin 3",
            "power: button",
            "init: stopping the system (off)",
            "init: stopping power",
            "init: power stopped: ",
            "init: stopping uart",
            "init: stopped in ",
            qemu::SYSTEM_OFF_LINE,
        ],
    )
    .map_err(|e| format!("power button on {}: {e}", m.name))?;
    // The driver on the second CPU reads the ring of the first with a peek: the end path of the
    // kernel must not print again what it showed.
    qemu::expect_no_replay_at_the_end(&outcome.lines, "init: stopping uart")
        .map_err(|e| format!("power button on {}: {e}", m.name))?;
    let buttons = outcome
        .lines
        .iter()
        .filter(|l| l.contains("power: button"))
        .count();
    if buttons != 1 {
        return Err(format!(
            "power button on {}: {buttons} lines `power: button`, one expected",
            m.name
        ));
    }
    println!(
        "power button on {}: one press, the stop in order, one line off, no panic, powered off",
        m.name
    );
    Ok(())
}

/// The panic of a child comes whole (spec 13.2): a line with where it
/// panicked, CHILD_PANIC_AT and the line and column, then CHILD_PANIC on
/// the next line.
fn child_panic_comes_whole(lines: &[String]) -> Result<(), String> {
    let whole = lines.windows(2).any(|pair| {
        let place = pair[0].strip_prefix(CHILD_PANIC_AT).and_then(|p| {
            let (line, column) = p.strip_suffix(':')?.split_once(':')?;
            line.parse::<u32>().ok().zip(column.parse::<u32>().ok())
        });
        place.is_some() && pair[1] == CHILD_PANIC
    });
    if whole {
        Ok(())
    } else {
        Err("the child's panic did not come whole".into())
    }
}

fn gdb() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    println!(
        "QEMU is halted before the kernel starts (kernel entry: PA 0x40200000). In another terminal:\n  lldb {} -o 'gdb-remote 1234'\nCode before the MMU runs at physical addresses; see docs/debugging.md.",
        a.elf.display()
    );
    run_cmd(
        qemu::command(&qemu::VIRT, &a.image, Some(&a.boot_image)).args(["-nographic", "-s", "-S"]),
    )
}

/// `cargo xtask hvf` (spec 14, 15.2): on a Mac with Apple silicon, for
/// HVF_V3 and then HVF_V2, the boot of the normal build with the counter
/// at HVF_HZ, the console dialog, the test init under qemu::hvf_verdict,
/// the image of init's test table and the kernel tests, with a line of
/// results for each machine. Elsewhere it prints why it skips and
/// succeeds: `ci` does not run it.
fn hvf() -> Result<(), String> {
    if let Err(why) = hvf_host() {
        println!(
            "hvf: skipped: needs macOS on Apple Silicon with the Hypervisor framework ({why})"
        );
        return Ok(());
    }
    for (m, gic) in [(&qemu::HVF_V3, GIC_V3_LINE), (&qemu::HVF_V2, GIC_V2_LINE)] {
        let hz = boot_smoke(m, gic)?;
        if hz != HVF_HZ {
            return Err(format!("the counter runs at {hz} Hz on {}", m.name));
        }
        // Four CPUs on the real processor: the start through PSCI, the
        // block read without caches, the SGIs of every pair.
        smp_boot(m, gic)?;
        init_tests_on(m, false, SMP_CPUS)?;
        console_dialog(m)?;
        trace_dialog(m)?;
        // relibc's pthreads and the POSIX processes, the loader of files
        // among them, on the real processor.
        if m.name == qemu::HVF_V3.name {
            relibc_threads_probe(m)?;
            posix_procs_probe(m)?;
        }
        // The entropy device's DMA through the real processor's caches,
        // and the layer's generator across fork.
        entropy::probe(m)?;
        entropy::random_probe(m)?;
        // The display service: the buffer through the real processor's
        // caches, shown without a clean (spec 3, 3.4).
        gpu_probe::probe(m)?;
        // The composition service over it, the same way.
        comp_probe::probe(m)?;
        // The input service on the real processor, and its focus with the
        // display service.
        input_probe::probe(m)?;
        let init = init_tests(m, false)?;
        let svc = svc_tests(m)?;
        let mut kernel = 0;
        for pair in 0..20 {
            let variants = if pair % 2 == 0 {
                [Variant::Test, Variant::Baseline]
            } else {
                [Variant::Baseline, Variant::Test]
            };
            for variant in variants {
                let passed = kernel_tests(m, variant)?;
                if variant == Variant::Test {
                    kernel = passed;
                }
            }
        }
        for _ in 0..20 {
            kernel_tests(m, Variant::Trace)?;
        }
        write_measures()?;
        println!(
            "hvf on {}: boot ok, console dialog ok, entropy ok, relibc threads and POSIX processes ok on GICv3, init tests {init} passed (hole reads zero), service tests {svc} passed, kernel tests {kernel} passed",
            m.name
        );
    }
    Ok(())
}

fn write_measures() -> Result<(), String> {
    let a = build(Variant::Normal)?;
    let size = |path: &Path| {
        std::fs::metadata(path)
            .map(|m| m.len())
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    measure::write_all(&target_dir(), size(&a.image)?, size(&a.boot_image)?)
}

/// qemu::hvf_host on this host: its OS and processor, `sysctl -n
/// kern.hv_support` and `qemu-system-aarch64 -accel help`; a command that
/// does not run gives no output.
fn hvf_host() -> Result<(), String> {
    let output = |cmd: &mut Command| {
        cmd.output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    };
    qemu::hvf_host(
        std::env::consts::OS,
        std::env::consts::ARCH,
        &output(Command::new("sysctl").args(["-n", "kern.hv_support"])),
        &output(Command::new("qemu-system-aarch64").args(["-accel", "help"])),
    )
}

/// The names the layer's crates (`lib/posix-*`) may give the linker: the
/// platform's `stafeto_*` (and its `STAFETO_PLATFORM_ABI`) and posix-crt's
/// `__rt_main`. A C name there would stand in for relibc's, or clash with
/// it (step 5a′).
fn layer_symbol_allowed(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("stafeto_") || name == "__rt_main"
}

/// The C names in `listing`, the output of `llvm-nm --defined-only -g`:
/// the global symbols that are no Rust symbol (`_R`, `_ZN`), which the
/// linker would match with relibc's.
fn c_symbols(listing: &str) -> Vec<String> {
    listing
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (_, kind, name) = (words.next()?, words.next()?, words.next()?);
            (kind != "U" && !name.starts_with("_R") && !name.starts_with("_ZN"))
                .then(|| name.to_owned())
        })
        .collect()
}

/// The `.rlib` files cargo's JSON messages `messages` name for packages
/// whose crate starts with `posix_`.
fn layer_libraries(messages: &str) -> Vec<PathBuf> {
    messages
        .lines()
        .filter(|line| {
            line.contains("\"reason\":\"compiler-artifact\"") && line.contains("\"name\":\"posix_")
        })
        .flat_map(|line| {
            line.split('"')
                .filter(|word| word.ends_with(".rlib"))
                .map(PathBuf::from)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// No C names in the layer: the symbols of every crate of `lib/posix-*`,
/// as built for the programs, are Rust's or `layer_symbol_allowed`
/// (`no_mangle`, `export_name`, `global_asm!` and macros alike).
fn layer_c_names() -> Result<(), String> {
    let mut packages = Vec::new();
    for entry in std::fs::read_dir(root().join("lib")).map_err(|e| format!("lib: {e}"))? {
        let path = entry.map_err(|e| format!("lib: {e}"))?.path();
        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("posix-"))
        {
            continue;
        }
        let manifest = std::fs::read_to_string(path.join("Cargo.toml"))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let name = manifest
            .lines()
            .find_map(|line| line.strip_prefix("name = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or_else(|| format!("{}: no package name", path.display()))?;
        packages.push(name.to_owned());
    }
    let mut cmd = cargo();
    cmd.args([
        "build",
        "--release",
        "--target",
        PROGRAM_TARGET,
        "--message-format=json",
    ]);
    for package in &packages {
        cmd.args(["--package", package]);
    }
    let messages = stdout_of(&mut cmd)?;
    let libraries = layer_libraries(&messages);
    if libraries.len() < packages.len() {
        return Err(format!(
            "the layer's names: {} libraries for {} packages",
            libraries.len(),
            packages.len()
        ));
    }
    let nm = llvm_tool("llvm-nm")?;
    let mut found = Vec::new();
    for library in &libraries {
        let listing = stdout_of(
            Command::new(&nm)
                .args(["--defined-only", "-g", "--no-sort"])
                .arg(library),
        )?;
        for name in c_symbols(&listing) {
            if !layer_symbol_allowed(&name) {
                found.push(format!("{}: {name}", library.display()));
            }
        }
    }
    if found.is_empty() {
        println!(
            "layer C names: none in {} libraries, only stafeto_* and __rt_main",
            libraries.len()
        );
        Ok(())
    } else {
        Err(format!("C names in the layer (relibc has them): {found:?}"))
    }
}

/// The layer's `.data` and `.bss` in the ELF `elf`: the sizes of the
/// symbols of the layer's crates (`posix_*`, `rt`), by `llvm-nm`.
fn layer_data(elf: &Path) -> Result<u64, String> {
    let output = stdout_of(
        Command::new(llvm_tool("llvm-nm")?)
            .args(["--size-sort", "-S", "-C"])
            .arg(elf),
    )?;
    Ok(layer_data_of(&output))
}

/// `layer_data` of the output of `llvm-nm --size-sort -S -C`.
fn layer_data_of(listing: &str) -> u64 {
    listing
        .lines()
        .filter_map(|line| {
            let mut words = line.splitn(4, ' ');
            let (_, size, kind, name) =
                (words.next()?, words.next()?, words.next()?, words.next()?);
            let layer = name.starts_with("posix_") || name.starts_with("rt::");
            (layer && matches!(kind, "b" | "B" | "d" | "D"))
                .then(|| u64::from_str_radix(size, 16).ok())?
        })
        .sum()
}

/// The size of `.text` in the ELF `elf` (`llvm-size -A`).
fn text_size(elf: &Path) -> Result<u64, String> {
    let output = stdout_of(Command::new(llvm_tool("llvm-size")?).arg("-A").arg(elf))?;
    output
        .lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(".text")).then(|| words.next()?.parse().ok())?
        })
        .ok_or_else(|| format!("{}: no .text", elf.display()))
}

/// The test hooks of the reply journals went with the journals (spec 6.1):
/// no Cargo.toml of the workspace names the feature `transport-probe`.
fn no_transport_probe() -> Result<(), String> {
    let mut found = Vec::new();
    let mut paths = vec![root()];
    while let Some(path) = paths.pop() {
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == ".git")
            {
                continue;
            }
            let entries = std::fs::read_dir(&path).map_err(|e| format!("{path:?}: {e}"))?;
            for entry in entries {
                paths.push(entry.map_err(|e| format!("{path:?}: {e}"))?.path());
            }
        } else if path.file_name().is_some_and(|n| n == "Cargo.toml") {
            let text = std::fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
            if text.contains("transport-probe") {
                found.push(path);
            }
        }
    }
    if !found.is_empty() {
        return Err(format!("the feature transport-probe is back in {found:?}"));
    }
    println!("no Cargo.toml names transport-probe");
    Ok(())
}

/// The packages `ci_lints` checks as one command with `SERVICE_LINT_FEATURES`.
const SERVICE_LINT_PACKAGES: &[&str] = &[
    "proto-init",
    "proto-fs",
    "proto-uart",
    "proto-wire",
    "proto-clock",
    "proto-pipe",
    "rt",
    "posix-fs",
    "posix-signal-queue",
    "entries",
    "rtc",
    "boot-ladder",
    "levels",
    "posix-abi",
    "posix-crt",
    "posix-abi-probe",
    "posix-clock",
    "posix-clock-service",
    "posix-process-service",
    "process-client",
    "posix-clock-peer",
    "posix-tls-probe",
    "posix-thread",
    "posix-sync",
    "posix-thread-probe",
    "posix-shared-probe",
    "ext4ro",
    "init",
    "ramfs",
    "pipe",
    "shell",
    "uart",
    "virtio-console",
    "loader",
    "test-init",
    "test-child",
    "ext4ro-probe",
    "ramfs-probe",
    "service-budget",
    "test-svc",
    "rtbench",
    "rtbench-posix",
    "rtbench-load",
    "tty",
    "tty-probe",
    "virtio-rng",
    "entropy-probe",
    "console-lines",
    "console-flood",
    "pc-probe",
    "pc-capture",
    "obj-watch",
    "wake-latency",
    "rp1-probe",
    "rp1",
    "gem",
    "gem-hw",
    "gem-probe",
    "entropy",
    "virtio-gpu",
    "compositor",
    "wm",
    "frame-load",
    "gpu-probe",
    "comp-probe",
    "focus-probe",
    "virtio-input",
    "input-probe",
    "netd",
    "net-probe",
    "pci-walk",
    "virtio-blk",
    "nvme-blk",
    "sd-blk",
    "datafsd",
    "datakey",
    "data-probe",
    "blk-probe",
    "pkgd",
    "store-probe",
    "pkg",
    "gdbstub",
    "debug-target",
    "layer",
    "runas",
    "layerd",
    "layer-names",
];

/// The features `ci_lints` checks the services and their probes with, one to a line so that branches that add one
/// merge.
const SERVICE_LINT_FEATURES: &[&str] = &[
    "loader/break-tls-library-base",
    "rp1-probe/break-ignore-link",
    "rp1/break-ungated",
    "rp1/no-cycle",
    "rp1/break-ready-always",
    "rp1/break-rp1-live",
    "rp1/break-usb-window-left-open",
    "rp1/break-usb-window-unchecked",
    "rp1/break-usb-readback-unchecked",
    "rp1/probe-stay",
    "rp1/break-low-beat",
    "rp1/probe-rp1-cycle",
    "rp1/probe-rp1-follow",
    "posix-clock-service/publish-delay",
    "posix-clock-service/break-publish-late",
    "gem/break-no-clean",
    "gem/break-no-invalidate-before",
    "gem/break-no-invalidate-after",
    "gem/break-no-barrier",
    "gem/break-early-enable",
    "gem/break-window-early",
    "gem/break-link-unchecked",
    "gem/break-usb-window-unseen",
    "gem/break-speed-kept",
    "gem/break-msix-not-opened",
    "netd/break-idle-no-fence",
    "netd/break-gem-no-held",
    "netd/break-gem-missed-reset",
    "netd/break-gem-no-watchdog",
    "netd/break-gem-no-kick",
    "netd/break-gem-hresp-ignored",
    "netd/break-gem-down-armed",
    "netd/break-gem-restart-held",
    "netd/break-gem-polled-for-good",
    "netd/break-gem-full-missed",
    "netd/break-gem-send-ends",
    "netd/break-gem-send-unlimited",
    "netd/break-gem-busy-ends",
    "netd/break-gem-rx-no-ask",
    "netd/break-gem-rx-unlimited",
    "netd/break-gem-rx-room",
    "netd/break-gem-rx-fault",
    "netd/probe-gem-die",
    "netd/probe-gem-faults",
    "netd/probe-gem-cycle",
    "netd/probe-gem-poll",
    "netd/probe-gem-no-iack",
    "uart/crash",
    "uart/restart-probe",
    "virtio-console/crash",
    "init/dma-watch",
    "test-init/break-place-sent-late",
    "test-init/break-timer-low",
    "test-init/break-test-hang",
    "init/break-init-follow-counted",
    "init/break-vpn-snapshot-writable",
    "init/break-identity-order",
    "init/break-identity-keep",
    "init/break-vpn-fresh-key",
    "init/break-no-start-watch",
    "init/break-status-write",
    "init/break-restart-silent",
    "posix-shared-probe/input-probe",
    "posix-process-service/adoption-refusals",
    "posix-process-service/break-child-kept",
    "posix-process-service/debug",
    "posix-abi/break-fork-late-ask",
    "posix-abi/break-delivery-send-defers",
    "posix-abi/break-fork-lock-call",
    "posix-abi/rtbench",
    "init/cost",
    "netd/profile",
    "virtio-rng/crash",
    "virtio-rng/steps",
    "entropy/steps",
    "entropy/report",
    "virtio-gpu/crash",
    "virtio-gpu/steps",
    "compositor/steps",
    "compositor/calibrate",
    "compositor/irq-trace",
    "compositor/late-open",
    "compositor/break-compositor-chunk-map",
    "compositor/break-compositor-map-on-step",
    "compositor/break-compositor-unmap-early",
    "compositor/break-compositor-status",
    "comp-probe/quick",
    "focus-probe/quick",
    "virtio-input/steps",
    "input-probe/quick",
    "netd/probe",
    "netd/break-udp-close-drop",
    "netd/break-udp-whole-ignored",
    "netd/steps",
    "netd/switch-response",
    "netd/switch-tx-hold",
    "netd/break-switch-rest-load",
    "netd/switch-stamps",
    "netd/switch-stamps-short",
    "netd/switch-budget-state",
    "netd/demand-record",
    "netd/break-switch-below-stack",
    "virtio-blk/crash",
    "virtio-blk/probe-blk-owes-flush",
    "virtio-blk/steps",
    "sd-blk/crash",
    "sd-blk/break-sd-blk-flush-unasked",
    "sd-blk/break-sd-blk-flush-first",
    "sd-blk/break-sd-blk-range",
    "sd-blk/break-sd-blk-write-lost",
    "sd-blk/break-sd-blk-error-ok",
    "sd-blk/break-sd-blk-write-offset",
    "nvme-blk/steps",
    "nvme-blk/crash",
    "nvme-blk/break-nvme-identity",
    "nvme-blk/break-nvme-write-offset",
    "nvme-blk/probe-controller-down",
    "nvme-blk/break-nvme-exit-with-cache",
    "datafsd/probe-disk-crash-stop",
    "pkgd/steps",
    "pkgd/crash",
    "pkgd/no-ready",
    "datafsd/steps",
    "datafsd/crash",
    "layerd/steps",
    "layerd/probe-restart",
    "layerd/hold-lines",
    "layerd/break-layerd-hasher-below-programs",
    "layerd/probe-line-pile",
    "layerd/break-layerd-lines-in-one-step",
    "layerd/break-layerd-lend-off",
    "layerd/probe-lend",
    "layerd/probe-waits",
    "layerd/break-layerd-commit-long",
    "datafsd/wake-stats",
    "datafsd/break-datafs-worker-at-programs",
    "layerd/break-layerd-whiteout",
    "layerd/break-layerd-search",
    "layerd/break-layerd-no-mark",
    "layerd/break-layerd-sticky",
    "layerd/break-layerd-one-step",
    "layerd/break-layerd-change-one-step",
    "layerd/break-layerd-slots",
    "layerd/break-layerd-compact-one-step",
    "layerd/break-layerd-chain-unlink",
    "layerd/break-layerd-epoch",
    "layerd/break-layerd-copy-counter-ino",
    "layerd/break-layerd-copy-attrs",
    "layerd/break-layerd-copy-in-loop",
    "layerd/break-layerd-copy-elf",
    "layerd/break-layerd-copy-recheck",
    "layerd/break-layerd-build-order",
    "layerd/break-layerd-work-at-start",
    "layerd/break-layerd-worker-walk-waits",
    "layerd/break-layerd-bounce-keeps-waiters",
    "layerd/break-layerd-bounce-ignored",
    "layerd/break-layerd-gates-open",
    "layerd/break-layerd-unnamed-at-start",
    "layerd/break-layerd-walk-open-raw",
    "layerd/break-layerd-walk-stored",
    "layerd/break-layerd-walk-swallowed",
    "layerd/break-layerd-move-walk-failed",
    "layerd/break-layerd-build-over-work",
    "layerd/break-layerd-frozen-no-mark",
    "layerd/break-layerd-frozen-copy-source",
    "layerd/break-layerd-freeze-writers",
    "layerd/break-layerd-writers-at-once",
    "layerd/break-layerd-verity-descriptor",
    "layerd/break-layerd-manifest-order",
    "layerd/break-layerd-hash-in-loop",
    "layerd/break-layerd-check-no-read",
    "layerd/break-layerd-frozen-link-exdev",
    "layerd/break-layerd-no-quiesce",
    "layerd/break-layerd-freeze-admits",
    "layerd/break-layerd-freeze-patient",
    "layerd/break-layerd-stat-in-request",
    "datakey/break-datakey-no-wait",
    "datafsd/probe-restart",
    "datafsd/probe-disk-crash",
    "datafsd/probe-disk-crash-every",
    "datafsd/break-follow-none",
    "datafsd/break-follow-no-repeat",
    "datafsd/break-follow-any-disk",
    "datafsd/break-follow-unbounded",
    "datafsd/break-datafs-stats-writes",
    "datafsd/break-iostats-walk",
    "datafsd/probe-disk-delay",
    "datafsd/break-datafs-flush-each",
    "datafsd/break-datafs-stop-ignored",
    "datafsd/break-datafs-data-cache-off",
    "datafsd/break-datafs-data-cache-stale",
    "datafsd/break-datafs-step-uncapped",
    "datafsd/break-datafs-walk-whole-tree",
    "datafsd/break-datafs-walk-unsynced",
    "datafsd/break-datafs-close-unsynced",
    "datafsd/break-datafs-flush-mark",
    "datafsd/break-datafs-open-flush",
    "datafsd/break-datafs-statfs-walks",
    "datafsd/break-datafs-alloc-unmarked",
    "datafsd/break-datafs-walk-wait-never-holds",
    "datafsd/break-datafs-walk-no-second-look",
    "datafsd/break-datafs-short-pick",
    "datafsd/break-datafs-work-skip",
    "datafsd/break-datafs-copy-tail",
    "datafsd/break-datafs-walk-wake-lost",
    "datafsd/probe-pred-check",
    "datafsd/probe-pred-map-off",
    "datafsd/break-datafs-layers-visible",
    "datafsd/break-grow-whole",
    "datafsd/break-grow-unheld",
    "datafsd/break-grow-stat-held",
    "datafsd/break-grow-walk-blind",
    "datafsd/break-grow-walk-syncs",
    "datafsd/break-grow-kept",
    "datafsd/break-grow-discard-silent",
    "datafsd/break-datafs-broken-open",
    "datafsd/break-datafs-walk-file-whole",
    "datafsd/break-datafs-files-24",
    "layer/break-layer-check-exit",
    "layerd/break-layerd-data-in-loop",
    "layerd/break-layerd-data-no-check",
    "layerd/probe-slow-build",
    "layerd/break-layerd-build-stall-unwatched",
    "layerd/break-layerd-own-check-holds",
    "layerd/break-layerd-sealed-unlent",
    "layerd/break-layerd-beat-drops-lend",
    "layerd/break-layerd-posted-unlent",
    "layerd/break-layerd-jobs-unreserved",
    "layerd/break-layerd-sealed-untold",
    "layerd/break-layerd-freeze-waits-seal",
    "layerd/break-layerd-rollback-unsealed",
    "layerd/probe-stall-build",
    "layerd/break-layerd-ready-unnotified",
    "layerd/break-layerd-walk-unnotified",
    "layerd/break-layerd-walk-end-lost",
    "layerd/break-layerd-change-in-loop",
    "layerd/break-layerd-reap-in-loop",
    "layerd/break-layerd-change-resent",
    "layerd/break-layerd-walk-spin",
    "layerd/break-layerd-walk-blocks",
    "layerd/break-layerd-walk-chatter",
    "layerd/break-layerd-register-late",
    "pipe/break-memfd-zero-floor",
    "pipe/pipe-counters",
    "ramfs/break-ramfs-pass-leak",
    "ramfs/break-ramfs-reclaim-wake",
    "ramfs/break-fastmem-step",
    "pipe/break-eventfd-no-sequence",
    "pipe/break-pipe-page-unchecked",
    "pipe/break-pollout-one-byte",
    "netd/break-consumer-share-over-budget",
    "netd/break-switch-timer-cancel",
    "netd/break-epoch-unconfirmed",
    "netd/break-net-bytes-consumer",
    "netd/break-conn-scan-whole",
    "netd/break-census-unasked",
    "netd/break-census-counted-early",
    "netd/census-count",
    "netd/switch-period-trace",
    "layerd/probe-slow-copy",
    "layerd/break-layerd-copy-full-starting",
    "layerd/break-layerd-copy-place-unwoken",
    "netd/break-vpn-methods-open",
    "netd/boot-peers",
    "netd/break-boot-data-after-window",
    "netd/boot-crash-once",
    "netd/boot-hang-once",
    "init/vpn-boot-probe",
    "init/break-boot-kill-behind-worker",
    "netd/break-join-answers-early",
];

/// The lints of `ci` of the host crates and the programs. All of them run and the error names
/// those that failed. The lints of the kernel's builds are `ci_kernel_lints`.
fn ci_lints() -> Result<(), String> {
    let mut failed = ci::Lints::default();
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "otlp",
        "--package",
        "otlp-metrics",
        "--package",
        "gdbproto",
        "--package",
        "pbw",
        "--package",
        "abi",
        "--package",
        "bootimg",
        "--package",
        "dynlink",
        "--package",
        "ext4ro",
        "--package",
        "posix-path",
        "--package",
        "posix-fd",
        "--package",
        "posix-fs",
        "--package",
        "posix-change",
        "--package",
        "posix-types",
        "--package",
        "posix-heap",
        "--package",
        "posix-map",
        "--package",
        "posix-order",
        "--package",
        "posix-request",
        "--package",
        "posix-time",
        "--package",
        "posix-timerfd",
        "--package",
        "posix-signals",
        "--package",
        "posix-signal-queue",
        "--package",
        "entries",
        "--package",
        "elfcore",
        "--package",
        "console-line",
        "--package",
        "rtc",
        "--package",
        "boot-ladder",
        "--package",
        "levels",
        "--package",
        "posix-credentials",
        "--package",
        "proto-process",
        "--package",
        "kboot",
        "--package",
        "kcore",
        "--package",
        "firmware-tree",
        "--package",
        "proto-init",
        "--package",
        "proto-fs",
        "--package",
        "proto-uart",
        "--package",
        "proto-wire",
        "--package",
        "proto-clock",
        "--package",
        "proto-pipe",
        "--package",
        "proto-loader",
        "--package",
        "xtask",
        "--package",
        "proto-tty",
        "--package",
        "virtio-pci",
        "--package",
        "pci",
        "--package",
        "ena",
        "--package",
        "nvme",
        "--package",
        "gpt",
        "--package",
        "sd-window",
        "--package",
        "sdhci",
        "--package",
        "datafs",
        "--package",
        "proto-data",
        "--package",
        "proto-entropy",
        "--package",
        "posix-random",
        "--package",
        "proto-gpu",
        "--package",
        "wfd",
        "--package",
        "wfc",
        "--package",
        "proto-comp",
        "--package",
        "proto-input",
        "--package",
        "proto-net",
        "--package",
        "proto-blk",
        "--package",
        "proto-pkg",
        "--package",
        "virtio-mmio",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ]));
    // The libraries of init, of the UART driver and of the shell and their
    // tests on the host; their programs build for stafeto alone, below.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "init",
        "--package",
        "ramfs",
        "--package",
        "pipe",
        "--package",
        "pkg",
        "--package",
        "gdbstub",
        "--package",
        "debug-target",
        "--package",
        "layer",
        "--package",
        "traced",
        "--package",
        "shell",
        "--package",
        "uart",
        "--package",
        "virtio-console",
        "--package",
        "posix-process-service",
        "--package",
        "tty",
        "--package",
        "virtio-rng",
        "--package",
        "entropy",
        "--package",
        "virtio-gpu",
        "--package",
        "compositor",
        "--package",
        "wm",
        "--package",
        "frame-load",
        "--package",
        "virtio-input",
        "--package",
        "virtio-blk",
        "--package",
        "pkgd",
        "--package",
        "layerd",
        "--package",
        "sd-blk",
        "--package",
        "netd",
        "--package",
        "neighbour-learn",
        "--lib",
        "--tests",
        "--",
        "-D",
        "warnings",
    ]));
    // The code of the shared library's layer (the feature `shared`) is not in the list above.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-crt",
        "--features",
        "shared",
        "--lib",
        "--tests",
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "abi",
        "--package",
        "bootimg",
        "--target",
        KERNEL_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The EFI loader and the translation it runs, for the target of UEFI
    // applications.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "efi-loader",
        "--package",
        "firmware-tree",
        "--target",
        "aarch64-unknown-uefi",
        "--",
        "-D",
        "warnings",
    ]));
    // The kernel's code: every unsafe block says why it is sound.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "kboot",
        "--package",
        "kcore",
        "--target",
        KERNEL_TARGET,
        "--",
        "-D",
        "warnings",
        "-D",
        "clippy::undocumented_unsafe_blocks",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "karch",
        "--features",
        "ktest,early-marks,fault-probe,overflow-probe,break-unmap-local",
        "--target",
        KERNEL_TARGET,
        "--",
        "-D",
        "warnings",
        "-D",
        "clippy::undocumented_unsafe_blocks",
    ]));
    let packages = SERVICE_LINT_PACKAGES.iter().flat_map(|p| ["--package", p]);
    failed.lint(
        cargo()
            .arg("clippy")
            .args(packages)
            .args(["--features", &SERVICE_LINT_FEATURES.join(",")])
            .args(["--target", PROGRAM_TARGET, "--", "-D", "warnings"]),
    );
    // wgd has no allocator, and the features of the services above would give it one: apart.
    for features in [
        "",
        "restart-probe,session-probe",
        "idle-probe,break-idle-scan",
        "flood-probe,break-wgd-tx-ring-64",
    ] {
        failed.lint(
            cargo()
                .args(["clippy", "--package", "wgd", "--features", features])
                .args(["--target", PROGRAM_TARGET, "--", "-D", "warnings"]),
        );
    }
    // Init as it ships, without the feature of the probe of a stop.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "init",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The probes of the kernel's watchdog over init (xtask watchdog).
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "init",
        "--features",
        "wdog-arm-hang,wdog-arm-panic,wdog-arm-off,wdog-arm-block,end-panic",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The feed of the watchdog, its probes and their planted faults.
    for features in [
        "watchdog",
        "unarmed-mark",
        "debugger-mark",
        "break-wdog-low-slot",
        "break-wdog-feed-thread",
        "break-wdog-stop-unfed,table-power-button",
        "break-wdog-stop-withhold,table-power-button",
        "wdog-slow-worker",
        "wdog-starve-worker",
        "break-wdog-hung-worker",
        "break-wdog-arm-first,table-cycle",
        "break-wdog-no-retry,watchdog",
    ] {
        failed.lint(cargo().args([
            "clippy",
            "--package",
            "init",
            "--features",
            features,
            "--target",
            PROGRAM_TARGET,
            "--",
            "-D",
            "warnings",
        ]));
    }
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-shared-probe",
        "--features",
        "interrupt-probe",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The layer under relibc (posix-abi without its C names), apart: the
    // feature would take the C names from the programs above.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-platform",
        "--package",
        "relibc-hello",
        "--package",
        "smp-speedup",
        "--package",
        "relay-probe",
        "--package",
        "core-probe",
        "--package",
        "relibc-threads",
        "--package",
        "cxx-probe",
        "--package",
        "gles-cube",
        "--package",
        "gles3-demo",
        "--package",
        "posix-procs",
        "--package",
        "os-test-run",
        "--package",
        "posix-random-probe",
        "--package",
        "posix-display-probe",
        "--package",
        "posix-data-probe",
        "--package",
        "layer-posix-probe",
        "--package",
        "layer-time",
        "--package",
        "posix-window-probe",
        "--package",
        "posix-manager-probe",
        "--package",
        "desk",
        "--package",
        "desk-client",
        "--package",
        "wfd-demo",
        "--package",
        "wfc-demo",
        "--package",
        "wfc-producer",
        "--package",
        "pkg-slot-probe",
        "--package",
        "display-run",
        "--package",
        "posix-pty",
        "--package",
        "posix-sync-probe",
        "--package",
        "posix-resources-probe",
        "--package",
        "layer-probe",
        "--package",
        "layer-user",
        "--package",
        "posix-map-probe",
        "--package",
        "posix-sock",
        "--package",
        "posix-fdx",
        "--package",
        "posix-ipc",
        "--package",
        "gencat",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The breaks of the limits, apart: they change posix-crt for every program linted with them.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-resources-probe",
        "--features",
        "break-setgroups-16,break-arg-max-64k,break-long-walk,break-long-dotdot,break-long-real,break-stack-hot,break-data-all-lazy,break-mlock-no-commit,break-start-ignores-commit",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "relibc-threads",
        "--features",
        "break-create-waits-child,break-stack-top-cold,break-stack-no-bus,break-realtime-lazy,break-lock-ended-stack,break-mmap-ended-stack,break-limit-no-entry,break-raise-not-owed,break-entry-forgets-note",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    for package in ["datafs", "posix-map", "proto-data"] {
        let features = GENERATION_BREAKS
            .iter()
            .filter(|b| b.0 == package)
            .map(|b| b.1)
            .collect::<Vec<_>>()
            .join(",");
        failed.lint(cargo().args([
            "clippy",
            "-p",
            package,
            "--tests",
            "--features",
            &features,
            "--",
            "-D",
            "warnings",
        ]));
    }
    let cache_features = data_posix::CACHE_BREAKS.map(|b| b.0).join(",");
    failed.lint(cargo().args([
        "clippy",
        "-p",
        "posix-data-probe",
        "--features",
        &cache_features,
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The deliberate breaks of the probe (`cargo xtask posix-fdx-breaks`; that of the pipe service
    // is in the list of features above) compile and stay clean.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-fdx",
        "--features",
        "break-memfd-layer-offset,break-memfd-no-zero,break-memfd-remap-copy,break-memfd-no-hold,break-signalfd-router,break-signalfd-publish-late,break-signalfd-foreign-read",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The deliberate breakage of the notes of a core (`core-probe breaks`).
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "elfcore",
        "--features",
        "break-core-note-type",
        "--",
        "-D",
        "warnings",
    ]));
    // The deliberate breaks of the rules of `Method::Debug` (`debug-rule-breaks`).
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-process-service",
        "--features",
        "break-debug-any-uid,break-debug-ancestor,break-debug-group,break-debug-loading,break-debug-init-started,\
         break-debug-second-session,break-debug-fifth-session,break-debug-stop-at-image,\
         break-debug-stop-orphan",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    // The deliberate breaks of the pair probe (`cargo xtask wl-pair breaks`) live in the layer.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-abi",
        "--features",
        "break-wl-no-peercred,break-wl-mremap-enosys,break-wl-seals-file,break-poll-labelled-timer,break-net-lost-stays,break-fast-room,break-cancel-masks-error,break-core-one-thread,break-core-credentials,break-core-no-wait,break-core-stop-scan,break-core-stop-retry,break-siginfo-inline,break-altstack-unchecked,break-core-park-unpublished,break-suspend-late-handled,break-sleep-late-handled,break-sleep-once-converted,break-timerfd-late-restart,break-signalfd-late-restart,break-fork-copies-ended,break-lock-hook,break-lock-wait-spin",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "posix-thread-probe",
        "--features",
        "cancel-input,break-threads-stay,break-realtime-turns",
        "--target",
        PROGRAM_TARGET,
        "--",
        "-D",
        "warnings",
    ]));
    failed.finish()
}

/// The lints of `ci` of the kernel: one build a variant, and the builds of two features that no
/// variant holds.
fn ci_kernel_lints() -> Result<(), String> {
    let mut failed = ci::Lints::default();
    for variant in Variant::ALL {
        let mut cmd = cargo();
        cmd.args([
            "clippy",
            "--package",
            "kernel",
            "--release",
            "--target",
            KERNEL_TARGET,
        ]);
        if let Some(feature) = variant.feature() {
            cmd.args(["--features", feature]);
        }
        failed.lint(cmd.args([
            "--",
            "-D",
            "warnings",
            "-D",
            "clippy::undocumented_unsafe_blocks",
        ]));
    }
    // The deliberate break of the debugger's protocol builds.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "gdbproto",
        "--all-targets",
        "--features",
        "break-gdb-page,break-serial-resend-at-once,break-serial-fixed-resend,break-serial-no-acks,break-serial-no-barrier",
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "gdbstub",
        "--all-targets",
        "--features",
        "break-serial-idle",
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "uart",
        "--lib",
        "--tests",
        "--features",
        "break-uart-stream-repeats",
        "--",
        "-D",
        "warnings",
    ]));
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "gdbstub",
        "--lib",
        "--tests",
        "--features",
        "break-gdbstub-start-runs-on,break-gdbstub-entry-leaves,break-gdbstub-input-interrupted,break-gdb-output-late,break-gdbstub-output-dropped,break-gdbstub-step-all",
        "--",
        "-D",
        "warnings",
    ]));
    // The diagnosis feature of the teardown (STAFETO_TEARDOWN_TRACE) builds.
    failed.lint(cargo().args([
        "clippy",
        "--package",
        "kernel",
        "--release",
        "--target",
        KERNEL_TARGET,
        "--features",
        "teardown-trace",
        "--",
        "-D",
        "warnings",
        "-D",
        "clippy::undocumented_unsafe_blocks",
    ]));
    failed.finish()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod lazy_break_tests {
    use super::{CALLS_LAST_TEST, EL0_LAST_TEST, every_el0_test_passed, lazy_caught};

    #[test]
    fn only_a_boot_with_every_el0_test_passed_is_booted_again() {
        let passed = format!("{CALLS_LAST_TEST} did not pass: an image of the tests did not run");
        assert!(every_el0_test_passed(&passed));
        let cut = format!("{EL0_LAST_TEST} did not pass: an image of the tests did not run");
        assert!(!every_el0_test_passed(&cut));
        assert!(!every_el0_test_passed(
            r#"1 test(s) failed: [("a_test", "words")]"#
        ));
    }

    #[test]
    fn a_lazy_break_is_caught_by_its_test_with_its_words() {
        let why = r#"2 test(s) failed: [("a_test", "the quota paid other than, more"), ("b_test", "the race did not happen")]"#;
        assert!(lazy_caught(why, "a_test", &["the quota paid other"]));
        assert!(lazy_caught(why, "b_test", &["other words", "the race did"]));
        assert!(!lazy_caught(why, "a_test", &["the race did not happen"]));
        assert!(!lazy_caught(why, "c_test", &["the quota paid other"]));
    }
}

#[cfg(test)]
mod process_repeat_tests {
    use super::*;

    #[test]
    fn counts_are_bounded_and_default_is_one() {
        assert_eq!(posix_procs_count(&[]).unwrap(), 1);
        for count in ["0", "51", "-1", "x"] {
            assert!(posix_procs_count(&["--repeat".into(), count.into()]).is_err());
        }
        assert_eq!(
            posix_procs_count(&["--repeat".into(), "50".into()]).unwrap(),
            50
        );
        assert!(posix_procs_count(&["--repeat".into()]).is_err());
    }

    #[test]
    fn a_later_run_still_requires_the_full_guest_verdict() {
        let missing = qemu::Outcome {
            lines: vec!["init: posix-procs ended: exit code 42, not restarted".into()],
            status: None,
            timed_out: false,
            stopped_on_marker: false,
            tagged: 0,
        };
        let mut visited = Vec::new();
        let result = process_repeat_each(4, |iteration| {
            visited.push(iteration);
            if iteration == 1 {
                Ok(())
            } else {
                posix_procs_verdict(&missing)
            }
        });
        let error = result.unwrap_err();
        assert_eq!(visited, [1, 2]);
        assert!(error.contains("run 2/4"), "{error}");
        assert!(error.contains("posix-procs: names ok"), "{error}");
    }
}

#[cfg(test)]
mod workspace_root_tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        /// A directory of its own: the tests of one process run at the same
        /// time, and the clock of macOS can give two of them one stamp
        /// (#345); the counter tells them apart.
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "stafeto-xtask-roots-{}-{n}-{stamp}",
                std::process::id()
            ));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }
        fn checkout(&self, name: &str) -> PathBuf {
            let root = self.0.join(name);
            for marker in ["Cargo.toml", "xtask/Cargo.toml", "tools/build-relibc.py"] {
                let path = root.join(marker);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, "source marker\n").unwrap();
            }
            root
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The probes of Phases 7, 8 and 13 run on the Cortex-A53 with the
    /// kernel entered at EL2, as on the PinePhone.
    #[test]
    fn the_boot_jobs_run_the_posix_probes_on_the_a53_at_el2() {
        let names: Vec<_> = boot_jobs(Vec::new())
            .iter()
            .map(|j| j.name().to_owned())
            .collect();
        for name in ["posix-procs EL2", "posix-map EL2", "posix-interrupt EL2"] {
            assert!(names.iter().any(|n| n == name), "{name}");
        }
        assert_eq!(qemu::VIRT_EL2.cpu, "cortex-a53");
        assert!(qemu::VIRT_EL2.machine.contains("virtualization=on"));
    }

    #[test]
    fn resolves_the_current_checkout_beside_another_origin() {
        let fixture = Fixture::new();
        let origin = fixture.checkout("compiled-a");
        let current = fixture.checkout("current-b");
        let nested = current.join("tests/probe/src");
        std::fs::create_dir_all(&nested).unwrap();
        assert_eq!(workspace_root_from(&nested).unwrap(), current);
        assert_eq!(workspace_root_from(&origin).unwrap(), origin);
        assert_ne!(workspace_root_from(&nested).unwrap(), origin);
    }

    #[test]
    fn rejects_outside_or_incomplete_source_markers() {
        let fixture = Fixture::new();
        assert!(workspace_root_from(&fixture.0).is_err());
        let partial = fixture.0.join("partial");
        std::fs::create_dir_all(partial.join("xtask")).unwrap();
        std::fs::write(partial.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(partial.join("xtask/Cargo.toml"), "[package]\n").unwrap();
        assert!(workspace_root_from(&partial).is_err());
    }
}

#[cfg(test)]
mod entropy_in_images_tests;

#[cfg(test)]
mod lint_tests {
    use super::{SERVICE_LINT_FEATURES, SERVICE_LINT_PACKAGES};

    /// cargo refuses the whole command when a feature names a package that is not selected, and
    /// then no package of the list is checked.
    #[test]
    fn every_lint_feature_names_a_listed_package() {
        for feature in SERVICE_LINT_FEATURES {
            let (package, _) = feature.split_once('/').expect("package/feature");
            assert!(
                SERVICE_LINT_PACKAGES.contains(&package),
                "{feature}: add {package} to SERVICE_LINT_PACKAGES or lint it apart"
            );
        }
    }
}
#[cfg(test)]
mod test_init_faults_tests {
    use super::test_init_faults;

    /// The unmap probe faults once on each CPU past the first (tests/init/src/smp.rs), so a
    /// count made for two CPUs refuses a run on four.
    #[test]
    fn the_fault_lines_of_the_test_init_grow_with_the_cpus() {
        assert_eq!(test_init_faults(false, 1), 16);
        assert_eq!(test_init_faults(true, 1), 14);
        assert_eq!(test_init_faults(false, 2), 21);
        assert_eq!(test_init_faults(false, 4), 23);
        assert_eq!(test_init_faults(false, 8), 27);
    }
}
#[cfg(test)]
mod asid_proof_tests {
    use super::{ASID_HELD, AsidProof, AsidRun};

    fn run(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| (*l).to_owned()).collect()
    }

    const HOLE: &str = "TEST window_over_a_hole_faults_only_its_process FAIL the child read the hole and did not fault";
    const BEGAN: &str = "smp: the ASID probe starts";
    const WRONG: &str = "TEST smp_processes_keep_their_pages_across_asid_generations FAIL a process read the page of another one under its ASID";

    /// The failure that HVF shows with the sound kernel catches no break (stafeto#1490), before
    /// a kernel that stops and before a run that ends.
    #[test]
    fn the_hole_of_hvf_catches_no_break() {
        let stopped = run(&[
            HOLE,
            BEGAN,
            "KERNEL PANIC: panicked at kernel/src/x.rs:1:1:",
        ]);
        let ended = run(&[HOLE, BEGAN, "TESTS DONE total=2 failed=1"]);
        for proof in [
            AsidProof::stop(&["released while free"]),
            AsidProof::stop(&[ASID_HELD]),
        ] {
            assert_eq!(proof.judge(&stopped), AsidRun::Missed);
            assert_eq!(proof.judge(&ended), AsidRun::Missed);
        }
        assert_eq!(AsidProof::pages().judge(&stopped), AsidRun::Again);
    }

    #[test]
    fn a_break_is_caught_by_its_words() {
        let stopped = run(&[HOLE, BEGAN, "ASID 13 released while free"]);
        assert_eq!(
            AsidProof::stop(&["released while free"]).judge(&stopped),
            AsidRun::Caught("ASID 13 released while free".into())
        );
        assert_eq!(
            AsidProof::pages().judge(&run(&[HOLE, BEGAN, WRONG])),
            AsidRun::Caught(WRONG.into())
        );
    }

    /// The test of the pages that passes, or fails for another reason, is a break nobody caught;
    /// a run that stops before its verdict or before the probes is repeated.
    #[test]
    fn a_run_without_a_verdict_is_repeated() {
        let pages = AsidProof::pages();
        for verdict in [
            "TEST smp_processes_keep_their_pages_across_asid_generations ok",
            "TEST smp_processes_keep_their_pages_across_asid_generations FAIL no memory",
        ] {
            assert_eq!(pages.judge(&run(&[BEGAN, verdict])), AsidRun::Missed);
        }
        let init = "init terminated by a fault: ESR=0x82000007 FAR=0x278b70 ELR=0x278b70";
        assert_eq!(pages.judge(&run(&[BEGAN, init])), AsidRun::Again);
        let later = "TEST smp_asid_of_a_process_that_ended_is_clean_on_every_cpu FAIL a child of the ASID probe ended some other way";
        let passed = "TEST smp_processes_keep_their_pages_across_asid_generations ok";
        assert_eq!(
            pages.judge(&run(&[BEGAN, passed, later])),
            AsidRun::Caught(later.into())
        );
        let free = AsidProof::stop(&["released while free"]);
        assert_eq!(free.judge(&run(&[HOLE, BEGAN, init])), AsidRun::Again);
        assert_eq!(
            AsidProof::stop(&["released while free"]).judge(&run(&["KERNEL PANIC: x"])),
            AsidRun::Again
        );
    }
}
