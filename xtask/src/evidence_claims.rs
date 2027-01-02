// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rows of `docs/evidence.md`: each real-time claim of the documentation with its probe, its
//! deliberate break and its recorded numbers. A claim is marked in the documentation with an HTML
//! comment `claim:ID`. A new number comes with its date and machine, from a run or from a document
//! of this repository. A claim with nothing behind it keeps empty lists and shows as such.

/// One claim.
#[derive(Clone, Copy)]
pub(crate) struct Claim {
    pub id: &'static str,
    pub claim: &'static str,
    pub probes: &'static [Probe],
    pub breaks: &'static [Break],
    pub records: &'static [Record],
    /// The issue of a probe that fails at present: its number.
    pub failing: Option<u32>,
    /// What the evidence leaves out.
    pub note: &'static str,
}

/// The command that checks a claim.
pub(crate) struct Probe {
    pub command: &'static str,
    /// Whether CI runs it.
    pub ci: bool,
    pub checks: &'static str,
    /// A file and a text in it that goes when the probe goes.
    pub anchor: (&'static str, &'static str),
}

/// A cargo feature with a deliberate defect.
pub(crate) struct Break {
    pub feature: &'static str,
    pub command: &'static str,
    pub caught: &'static str,
    /// The `Cargo.toml` that declares the feature.
    pub manifest: &'static str,
    /// A file and a text in it that goes when nothing builds the break.
    pub used: (&'static str, &'static str),
}

/// A recorded number.
pub(crate) struct Record {
    pub what: &'static str,
    pub value: &'static str,
    pub date: Option<&'static str>,
    pub machine: &'static str,
    pub from: From,
}

/// Where a number comes from.
#[derive(Clone, Copy)]
pub(crate) enum From {
    /// A document of the repository and the text of it that holds the number.
    Doc(&'static str, &'static str),
    /// A run of the command, on the date and machine of the record.
    Run(&'static str),
    /// The row of the role in `cargo xtask rta`, computed for the page.
    Rta(&'static str),
}

pub(crate) const CLAIMS: &[Claim] = &[
    Claim {
        id: "kernel-bound",
        claim: "The longest stretch the kernel runs without taking an interrupt is measured, and CI holds it under 18,000 instructions.",
        probes: &[Probe {
            command: "cargo xtask kernel-test 512M icount",
            ci: true,
            checks: "Takes the longest stretch between two polls for an interrupt over the kernel tests under -icount and fails it above KERNEL_B_MAX (18,000 instructions).",
            anchor: ("xtask/src/main.rs", "job(\"kernel tests 512M icount\""),
        }],
        breaks: &[],
        records: &[
            Record {
                what: "longest stretch B, 512 MB",
                value: "7,717 ticks of 16 ns (protect_exec), one tick an instruction; limit 18,000",
                date: Some("2026-12-24"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask kernel-test 512M icount"),
            },
            Record {
                what: "longest stretch B, 512 MB",
                value: "8,870 ticks",
                date: None,
                machine: "QEMU TCG with -icount, host not recorded",
                from: From::Doc(
                    "docs/non-preemptible-paths.md",
                    "8,870 under -icount (OBJ step, part 3",
                ),
            },
        ],
        failing: None,
        note: "No break makes the gate of B itself fail; a host test feeds the judge a made-up line. The figure is the longest the tests reach, counts instructions and sees no caches or barriers. No bound in time on hardware.",
    },
    Claim {
        id: "kernel-hold",
        claim: "On several CPUs a kernel call blocks for at most its own longest stretch plus the holds of the lock OBJ by the other CPUs: B_4 = B + 3 * OBJ_HOLD_MAX stays under 32,000 instructions, and one hold under 4,000.",
        probes: &[Probe {
            command: "cargo xtask kernel-test 512M icount",
            ci: true,
            checks: "Under -icount, fails B_4 above B4_MAX and a hold of OBJ above OBJ_HOLD_MAX.",
            anchor: ("xtask/src/main.rs", "job(\"kernel tests 512M icount\""),
        }],
        breaks: &[Break {
            feature: "break-map-lazy-portion",
            command: "cargo xtask map-hold",
            caught: "The longest hold passes OBJ_HOLD_MAX and the run fails.",
            manifest: "kernel/Cargo.toml",
            used: ("xtask/src/main.rs", "\"icount,break-map-lazy-portion\""),
        }],
        records: &[
            Record {
                what: "B_4, 512 MB",
                value: "19,717 ticks; bound 32,000",
                date: Some("2026-12-24"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask kernel-test 512M icount"),
            },
            Record {
                what: "longest hold of OBJ, 512 MB",
                value: "3,839 ticks (the commands of other CPUs); bound 4,000",
                date: Some("2026-12-26"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask kernel-test 512M icount"),
            },
        ],
        failing: None,
        note: "Computed from single-CPU path lengths. A section of the commands of other CPUs weighs its threads; its longest hold under -icount is 3,839 instructions (#1302), and a dying timer beside them adds 52, which leaves 109 under OBJ_HOLD_MAX. The wait for a message copy is not measured (docs/smp.md).",
    },
    Claim {
        id: "kernel-portions",
        claim: "Long kernel operations run in bounded portions with a poll for interrupts between them.",
        probes: &[Probe {
            command: "cargo xtask kernel-test 512M icount",
            ci: true,
            checks: "Takes the longest stretch between two polls for an interrupt over the kernel tests under -icount and fails it above KERNEL_B_MAX (18,000 instructions).",
            anchor: ("xtask/src/main.rs", "job(\"kernel tests 512M icount\""),
        }],
        breaks: &[Break {
            feature: "break-map-one-section",
            command: "cargo xtask map-hold",
            caught: "The kernel test that counts the sections of mem_map fails.",
            manifest: "kernel/Cargo.toml",
            used: ("xtask/src/main.rs", "\"ktest,break-map-one-section\""),
        }],
        records: &[Record {
            what: "longest portion of the memory calls, 512 MB",
            value: "7,717 ticks (protect_exec)",
            date: Some("2026-12-24"),
            machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
            from: From::Run("cargo xtask kernel-test 512M icount"),
        }],
        failing: None,
        note: "The break covers the sections of mem_map. Several rows of docs/non-preemptible-paths.md say `number not measured`.",
    },
    Claim {
        id: "kernel-static",
        claim: "`cargo xtask wcet bound` gives a first static estimate for each system call and refuses a kernel with a path that takes OBJ twice; no proof of a worst-case time is claimed.",
        probes: &[Probe {
            command: "cargo xtask wcet bound",
            ci: true,
            checks: "Fails on a broken analysis and on a path that takes OBJ more than once; estimates above or below the measures are printed only.",
            anchor: ("xtask/src/ci.rs", "\"wcet bound\""),
        }],
        breaks: &[],
        records: &[
            Record {
                what: "estimate against measure, MemMap",
                value: "360,048 instructions estimated, 7,168 measured",
                date: Some("2026-12-24"),
                machine: "static analysis; measures on QEMU TCG with -icount, Apple M4 Pro",
                from: From::Run("cargo xtask wcet bound"),
            },
            Record {
                what: "loops without a bound",
                value: "32",
                date: Some("2026-12-24"),
                machine: "static analysis",
                from: From::Run("cargo xtask wcet bound"),
            },
        ],
        failing: None,
        note: "The estimate is far above the measures and incomplete for many calls. It bounds no path with an open loop.",
    },
    Claim {
        id: "priority-inheritance",
        claim: "Synchronous messages carry priority inheritance: a service works at its client's level under its own ceiling.",
        probes: &[Probe {
            command: "cargo xtask kernel-test 512M icount",
            ci: true,
            checks: "The kernel tests of the level a request and a notification tell.",
            anchor: ("kernel/src/ktest/calls.rs", "fn a_request_tells_its_level"),
        }],
        breaks: &[Break {
            feature: "break-lent-level",
            command: "cargo xtask lent-breaks",
            caught: "The test `a_request_tells_its_level` fails.",
            manifest: "kernel/Cargo.toml",
            used: ("xtask/src/main.rs", "\"ktest,break-lent-level\""),
        }],
        records: &[],
        failing: None,
        note: "No latency number is claimed. The kernel lends no level across processes for file leases (docs/data.md).",
    },
    Claim {
        id: "budget-enforced",
        claim: "A thread bound to a sporadic-server budget of C for each period T does not keep the CPU from lower levels beyond that budget.",
        probes: &[Probe {
            command: "cargo xtask budget-hog",
            ci: true,
            checks: "A hog with a budget beside a lower task, on one CPU and on four, under -icount.",
            anchor: ("xtask/src/main.rs", "job(\"budget-hog\""),
        }],
        breaks: &[Break {
            feature: "break-budget-refill",
            command: "cargo xtask budget-breaks",
            caught: "The host tests of kcore fail.",
            manifest: "kcore/Cargo.toml",
            used: ("xtask/src/budget_hog.rs", "\"break-budget-refill\","),
        }],
        records: &[Record {
            what: "the passing probe, on 1 and on 4 CPUs",
            value: "passes: in the loan phase 52 requests and 49 overruns with the service on the client's CPU, 9 and 8 with it on another",
            date: Some("2026-12-25"),
            machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
            from: From::Run("cargo xtask budget-hog"),
        }],
        failing: None,
        note: "CI runs the probe and its breaks (`budget-breaks`); the break above is judged by the host tests of kcore. A holder that runs out in the step of a notification while a second one heads the queue above a request leaves that request waiting for the replenishment when the channel records no sender that still waits (docs/levels.md).",
    },
    Claim {
        id: "service-budgets",
        claim: "The RAM file, pipe and terminal services each take at most C of each T from levels 33 and above, and work at level 32 once the budget is spent.",
        probes: &[Probe {
            command: "cargo xtask service-budget",
            ci: true,
            checks: "24 clients against a victim thread under -icount; the budget charged and the victim's share are gated.",
            anchor: ("xtask/src/main.rs", "job(\"service-budget\""),
        }],
        breaks: &[Break {
            feature: "break-budget-unbound",
            command: "cargo xtask budget-breaks",
            caught: "A service that binds no budget fails the gate.",
            manifest: "services/ramfs/Cargo.toml",
            used: ("xtask/src/service_budget.rs", "break-budget-unbound"),
        }],
        records: &[
            Record {
                what: "budget charged over the phase, RAM file service",
                value: "7,884 us of at most 9,194 us",
                date: Some("2026-12-24"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask service-budget"),
            },
            Record {
                what: "budget charged over the phase, pipe service",
                value: "2,099 us of at most 2,919 us",
                date: Some("2026-12-24"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask service-budget"),
            },
            Record {
                what: "budget charged over the phase, terminal service",
                value: "1,267 us of at most 2,919 us",
                date: Some("2026-12-24"),
                machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
                from: From::Run("cargo xtask service-budget"),
            },
        ],
        failing: None,
        note: "Levels at or below 32 get no share guarantee. One CPU under -icount.",
    },
    Claim {
        id: "budget-journal",
        claim: "`init` keeps a journal of the overruns of the budgets.",
        probes: &[Probe {
            command: "cargo xtask budget-journal",
            ci: true,
            checks: "On an image with `probe-overrun-lines`, one line in each 10 s for a budget that overruns in every period, none for one that does not; on the image as it ships, one line as a spell of 80 s begins and one as it ends.",
            anchor: ("xtask/src/budget_journal.rs", "pub fn run"),
        }],
        breaks: &[Break {
            feature: "break-overrun-ignore",
            command: "cargo xtask budget-breaks",
            caught: "The probe fails.",
            manifest: "services/init/Cargo.toml",
            used: ("xtask/src/budget_journal.rs", "\"break-overrun-ignore\""),
        }],
        records: &[Record {
            what: "verdict",
            value: "pass",
            date: Some("2026-12-24"),
            machine: "QEMU 11.1.2 TCG with -icount, Apple M4 Pro (emulator)",
            from: From::Run("cargo xtask budget-journal"),
        }],
        failing: None,
        note: "CI runs the probe and its breaks (`budget-breaks`).",
    },
    Claim {
        id: "response-analysis",
        claim: "The levels of the services form one map with a response-time analysis; the network switch has a period of 1 ms and a deadline of 1 ms. Meeting that deadline is not shown.",
        probes: &[Probe {
            command: "cargo xtask rta",
            ci: true,
            checks: "Response times of the budgeted servers from the level table and docs/contracts.toml; a host test holds the block of docs/levels.md to it.",
            anchor: (
                "xtask/src/rta.rs",
                "fn every_image_converges_and_the_page_tracks_the_maxima",
            ),
        }],
        breaks: &[Break {
            feature: "break-rta-no-merge",
            command: "cargo test -p xtask --features break-rta-no-merge rta::",
            caught: "The tests against the kernel's own budget server fail.",
            manifest: "xtask/Cargo.toml",
            used: ("docs/levels.md", "break-rta-no-merge"),
        }],
        records: &[
            Record {
                what: "network switch",
                value: "",
                date: None,
                machine: "analysis, nothing measured",
                from: From::Rta("netd-switch"),
            },
            Record {
                what: "network switch of the frame probe image",
                value: "",
                date: None,
                machine: "analysis, nothing measured",
                from: From::Rta("netd-switch-frame"),
            },
        ],
        failing: None,
        note: "Conditional on the declared demand; nothing caps the demand of the wire, so the switch has no bound (#1259); the levels below stay protected by its budget. It leaves out interrupts, context switches, cache refill, loans and every role with no budget. It mixes QEMU instruction counts with budgets and certifies no hardware deadline.",
    },
    Claim {
        id: "switch-response",
        claim: "The periodic thread of the network switch above the services answers within its period under the load of programs, as measured in QEMU.",
        probes: &[Probe {
            command: "cargo xtask switch-response",
            ci: false,
            checks: "The response of every period of the switch thread with and without load; the mode `one` has a gate (no period above 1 ms or late, in a rest phase one renewal of the neighbour entries and no spend of the switch's budget outside its window, at most two inside it and a bound on the switch's work there), the other runs measure.",
            anchor: ("xtask/src/switch_response.rs", "pub fn command"),
        }],
        breaks: &[
            Break {
                feature: "break-switch-below-stack",
                command: "cargo xtask switch-response break",
                caught: "The switch runs one level below the stack.",
                manifest: "services/netd/Cargo.toml",
                used: (
                    "xtask/src/switch_response.rs",
                    "\"break-switch-below-stack\"",
                ),
            },
            Break {
                feature: "break-switch-rest-load",
                command: "cargo xtask switch-response break-rest-load",
                caught: "A step of 450 us once a second at rest spends the budget outside a renewal's window.",
                manifest: "services/netd/Cargo.toml",
                used: ("xtask/src/switch_response.rs", "\"break-switch-rest-load\""),
            },
            Break {
                feature: "break-switch-renewal-work",
                command: "cargo xtask switch-response break-renewal",
                caught: "A step of 450 us more in a renewal's window passes the bound on the switch's work in it.",
                manifest: "services/netd/Cargo.toml",
                used: (
                    "xtask/src/switch_response.rs",
                    "\"break-switch-renewal-work\"",
                ),
            },
        ],
        records: &[
            Record {
                what: "longest response of a period in the quiet and load phases, one CPU, Mac",
                value: "273 to 479 us in seven runs; the switch's budget ran out at rest in one of them",
                date: Some("2026-12-25"),
                machine: "QEMU 11.1.2 with -icount, Apple M4 Pro (emulator)",
                from: From::Doc("docs/levels.md", "273 to 479 us in seven runs"),
            },
            Record {
                what: "spends of the switch's budget in a rest phase, one CPU, Linux host",
                value: "15 to 22 in each rest phase of three runs, responses up to 794 us; **the gate fails**",
                date: Some("2026-12-25"),
                machine: "QEMU 11.1.2 with -icount, GitHub arm64 Linux runner (emulator)",
                from: From::Doc("docs/levels.md", "15 to 22 times in each rest phase"),
            },
            Record {
                what: "longest response of a period, one CPU",
                value: "483, 549 and 573 us in three runs; period 1 ms",
                date: Some("2026-12-04"),
                machine: "QEMU 11.1 with -icount, Apple M4 Pro (emulator)",
                from: From::Doc("docs/levels.md", "483, 549 and 573 us after"),
            },
            Record {
                what: "longest response, budgets spent together, one CPU",
                value: "540 to 602 us",
                date: Some("2026-12-04"),
                machine: "QEMU 11.1 with -icount, Apple M4 Pro (emulator)",
                from: From::Doc("docs/levels.md", "540 to 602 us"),
            },
            Record {
                what: "late periods under a barrier of clients, two CPUs",
                value: "3.5 percent mean, **late periods remain**",
                date: Some("2026-12-04"),
                machine: "QEMU 11.1 MTTCG, Apple M4 Pro, shared host (emulator)",
                from: From::Doc("docs/levels.md", "| mean | 18.6 percent | 3.5 percent |"),
            },
        ],
        failing: None,
        note: "Run by hand. `switch-response aligned-gate` judges two sets of logs; CI does not run it. The analysis has no bound for the switch, and these runs give none (response-analysis).",
    },
    Claim {
        id: "switch-frame-wait",
        claim: "A frame of the wire waits at most P + 2 R_step for the switch (P the polling period, R_step the response of one step) while the budget is not spent.",
        probes: &[],
        breaks: &[],
        records: &[Record {
            what: "work of the longest pass of a window",
            value: "6.6 to 21.2 us; wall time up to 483 us",
            date: Some("2026-12-18"),
            machine: "AWS c6g.medium (virtualized)",
            from: From::Doc("docs/levels.md", "6.6 to 21.2 us"),
        }],
        failing: None,
        note: "R_step is not measured as a response. No probe checks the bound. The budget is spent under load (#969), and the section on bursts of docs/levels.md claims no bound for a frame of the switch.",
    },
    Claim {
        id: "service-steps",
        claim: "The steps of the services are counted under -icount against a budget in CI, and no step grows with the number of processes.",
        probes: &[Probe {
            command: "cargo xtask process-steps",
            ci: true,
            checks: "The longest step of each kind of the process service and its neighbours with a crowd of children.",
            anchor: ("xtask/src/main.rs", "job(\"process-steps 7\""),
        }],
        breaks: &[],
        records: &[Record {
            what: "longest step of the process service, 248 children",
            value: "87,950 ticks (SpawnStart), 4.3 times B: **above the bound of a step**",
            date: None,
            machine: "QEMU TCG with -icount, host not recorded",
            from: From::Doc("docs/non-preemptible-paths.md", "87,950"),
        }],
        failing: None,
        note: "SpawnStart, ExecStart, ForkStart and Create are longer than B and are to be split.",
    },
    Claim {
        id: "data-step",
        claim: "A step of a walk in the data file service reads at most 256 blocks of the device (192 for a walk of a path), so on AWS gp3 such a step is bound at 0.32 s.",
        probes: &[Probe {
            command: "cargo xtask layer-steps",
            ci: true,
            checks: "Fails a step that reads more blocks than its row.",
            anchor: ("xtask/src/main.rs", "job(\"layer-steps\""),
        }],
        breaks: &[Break {
            feature: "break-datafs-step-uncapped",
            command: "cargo xtask ci",
            caught: "The job `layer-steps break datafs-step-uncapped` requires the gate of the reads to fail.",
            manifest: "services/datafs/Cargo.toml",
            used: ("xtask/src/layer_steps.rs", "\"break-datafs-step-uncapped\""),
        }],
        records: &[Record {
            what: "time of one read",
            value: "0.63 ms; 256 reads x 0.63 ms x 2 = 0.32 s",
            date: None,
            machine: "AWS t4g.small with gp3 (virtualized)",
            from: From::Doc("docs/data.md", "a read costs 0.63 ms"),
        }],
        failing: None,
        note: "The count of reads is checked in CI; the time of a read is one measurement of one volume type.",
    },
    Claim {
        id: "data-walk",
        claim: "After a stop of the data service that was not clean, a volume of 1 GiB is walked for about 70 s before the first change.",
        probes: &[Probe {
            command: "cargo xtask data-probe fill",
            ci: false,
            checks: "Measures the first change after the mount with a clean stop and with a kill.",
            anchor: ("xtask/src/data_probe.rs", "\"fill\""),
        }],
        breaks: &[Break {
            feature: "break-datafs-walk-wait-never-holds",
            command: "cargo xtask data-probe fill breaks",
            caught: "A boot of the fill probe with a defect in the wait for the walk must fail.",
            manifest: "services/datafs/Cargo.toml",
            used: (
                "xtask/src/data_probe.rs",
                "\"break-datafs-walk-wait-never-holds\"",
            ),
        }],
        records: &[Record {
            what: "walk of 1 GiB",
            value: "66.6 s and 66.0 s",
            date: None,
            machine: "AWS t4g.small with gp3 (virtualized)",
            from: From::Doc("docs/data.md", "106,421 blocks in 66.6 s"),
        }],
        failing: None,
        note: "",
    },
    Claim {
        id: "cross-cpu",
        claim: "Handing work to a thread on another CPU is guarded by a limit on the median of S5x on HVF; the limit of the longest request waits for a board.",
        probes: &[Probe {
            command: "cargo xtask smp-probe",
            ci: false,
            checks: "On HVF the median of S5x is judged against S5X_HVF_NS.",
            anchor: ("xtask/src/main.rs", "const S5X_HVF_NS"),
        }],
        breaks: &[],
        records: &[
            Record {
                what: "S5x, target in WFI, GICv3 / GICv2",
                value: "306 / 440 ticks of 41.67 ns",
                date: Some("2026-12-25"),
                machine: "HVF on an M4 host, 4 CPUs (virtualized)",
                from: From::Doc(
                    "docs/smp.md",
                    "| S5x, target in WFI | 306 ticks | 440 ticks |",
                ),
            },
            Record {
                what: "S5x, target behind a lower thread",
                value: "131 / 224 ticks",
                date: Some("2026-12-25"),
                machine: "HVF on an M4 host, 4 CPUs (virtualized)",
                from: From::Doc(
                    "docs/smp.md",
                    "| S5x, target behind a lower thread | 131 ticks | 224 ticks |",
                ),
            },
            Record {
                what: "S5x, target in WFI, GICv3 runs 1 and 2 / GICv2, at 826176301",
                value: "215 and 193 (limit 219) / 371 ticks",
                date: Some("2026-12-26"),
                machine: "HVF on an M4 host, 4 CPUs (virtualized)",
                from: From::Doc(
                    "docs/smp.md",
                    "| S5x, target in WFI, 26 December | 215 ticks | 193 ticks | 219 ticks | 371 ticks |",
                ),
            },
            Record {
                what: "S5x, target behind a lower thread, GICv3 runs 1 and 2 / GICv2, at 826176301",
                value: "63 and 54 (limit 61) / 254 ticks",
                date: Some("2026-12-26"),
                machine: "HVF on an M4 host, 4 CPUs (virtualized)",
                from: From::Doc(
                    "docs/smp.md",
                    "| S5x, target behind a lower thread, 26 December | 63 ticks | 54 ticks | 61 ticks | 254 ticks |",
                ),
            },
            Record {
                what: "call to a service on another CPU",
                value: "217 / 492 ticks",
                date: Some("2026-12-25"),
                machine: "HVF on an M4 host, 4 CPUs (virtualized)",
                from: From::Doc(
                    "docs/smp.md",
                    "| call to a service on another CPU | 217 ticks | 492 ticks |",
                ),
            },
        ],
        failing: None,
        note: "A median guards against regression and bounds no request.",
    },
    Claim {
        id: "smp-analysis",
        claim: "The model for several CPUs is partitioned fixed-priority scheduling; bounds of a real-time analysis on several CPUs wait for a board.",
        probes: &[],
        breaks: &[],
        records: &[],
        failing: None,
        note: "A statement of what is missing: no response-time analysis on several CPUs has been checked on hardware.",
    },
    Claim {
        id: "signal-path",
        claim: "The path of pthread_kill to the handler of the target stays within S5_ICOUNT_MAX (3,063 instructions) on one CPU.",
        probes: &[Probe {
            command: "cargo xtask rtbench --short --icount",
            ci: true,
            checks: "Fails the `min` of the s5 rows above the guard.",
            anchor: ("xtask/src/main.rs", "job(\"rtbench-short\""),
        }],
        breaks: &[],
        records: &[],
        failing: None,
        note: "A guard against growth of the path. No number of it is recorded in the documentation.",
    },
    Claim {
        id: "posix-latency",
        claim: "Process creation through the POSIX layer takes the times in docs/status.md (`posix_spawn`, `exec`, `fork`).",
        probes: &[Probe {
            command: "cargo xtask rtbench",
            ci: false,
            checks: "The rows S10 to S22 on HVF and Apple VZ.",
            anchor: ("xtask/src/rtbench2.rs", "rtbench 2 on"),
        }],
        breaks: &[],
        records: &[
            Record {
                what: "posix_spawn to main, p50",
                value: "102 us",
                date: None,
                machine: "HVF on a Mac with Apple silicon (virtualized)",
                from: From::Doc("docs/status.md", "`posix_spawn` of a file takes 102 us p50"),
            },
            Record {
                what: "fork to the child's first statement, p50, small / 1 MiB / 8 MiB heap",
                value: "102 / 172 / 623 us",
                date: None,
                machine: "HVF on a Mac with Apple silicon (virtualized)",
                from: From::Doc(
                    "docs/status.md",
                    "small parent, 172 us with 1 MiB of heap and 623 us with 8 MiB",
                ),
            },
        ],
        failing: None,
        note: "Medians. No maximum and no bound is claimed.",
    },
    Claim {
        id: "lazy-touch",
        claim: "The first touch of a page of a lazy stack costs a median of 208 ns; a thread with deadlines takes its whole stack at once.",
        probes: &[Probe {
            command: "cargo xtask rtbench lazy",
            ci: false,
            checks: "One store to each of 1,024 pages with no frame, timed one by one.",
            anchor: ("xtask/src/rtbench.rs", "args == [\"lazy\"]"),
        }],
        breaks: &[],
        records: &[Record {
            what: "first touch: median and longest",
            value: "208 ns and 15.8 us",
            date: None,
            machine: "QEMU with HVF on the development Mac, one CPU (virtualized)",
            from: From::Doc(
                "docs/posix-coverage.md",
                "a median of 208 ns and a longest of 15.8 us",
            ),
        }],
        failing: None,
        note: "",
    },
    Claim {
        id: "frame-bound",
        claim: "At 640 by 400, and for damage of at most 45 bands, the compositor makes its frame within a period of 60 Hz.",
        probes: &[Probe {
            command: "cargo xtask frame-probe",
            ci: true,
            checks: "Ten phases of load; each is judged against the bound of the analysis of the frame time.",
            anchor: ("xtask/src/main.rs", "job(\"frame-probe\""),
        }],
        breaks: &[],
        records: &[Record {
            what: "longest compose, 640 by 400, phase full",
            value: "12.8 ms (bound 12.95 ms)",
            date: Some("2026-12-04"),
            machine: "QEMU TCG with -icount, one CPU, host not recorded (emulator)",
            from: From::Doc(
                "docs/compositor.md",
                "| compose, longest | 12.8 ms (bound 12.95 ms) | 39.4 ms |",
            ),
        }],
        failing: None,
        note: "Larger screens have frames of the whole screen that take several periods: 39.4 ms at 1024 by 768.",
    },
    Claim {
        id: "compositor-steps",
        claim: "Every step of the compositor stays under 18,369 ticks, and a band under 16,328, so the requests of other clients pass between bands.",
        probes: &[Probe {
            command: "cargo xtask comp-probe",
            ci: true,
            checks: "Gates the steps of the compositor under -icount.",
            anchor: ("xtask/src/main.rs", "job(\"comp-probe\""),
        }],
        breaks: &[Break {
            feature: "break-compositor-map-on-step",
            command: "cargo xtask comp-probe breaks",
            caught: "A step that maps a buffer is over the gate.",
            manifest: "services/compositor/Cargo.toml",
            used: (
                "xtask/src/comp_probe.rs",
                "\"break-compositor-map-on-step\"",
            ),
        }],
        records: &[Record {
            what: "longest step of the compositor, 640 by 400",
            value: "14,169 ticks (gate 18,369)",
            date: Some("2026-12-04"),
            machine: "QEMU TCG with -icount, one CPU (emulator)",
            from: From::Doc(
                "docs/compositor.md",
                "| longest step of the compositor (gate 18 369) | 14 169 | 14 169 |",
            ),
        }],
        failing: None,
        note: "",
    },
    Claim {
        id: "draw-level",
        claim: "A client that draws on the CPU at level 28 delays no paced client: no late frame beside it, and a wake-up at most 2,000 us longer.",
        probes: &[Probe {
            command: "cargo xtask gles-probe load",
            ci: false,
            checks: "Judges the drawing client beside paced clients under -icount.",
            anchor: ("docs/egl.md", "gles-probe load` judges the cube"),
        }],
        breaks: &[],
        records: &[],
        failing: None,
        note: "No measured number is recorded.",
    },
    Claim {
        id: "network-tail",
        claim: "Against Linux on one AWS vCPU, stafeto has the higher p99 latency at half load: **the comparison is lost**.",
        probes: &[Probe {
            command: "cargo xtask aws bench",
            ci: false,
            checks: "Paired measurement of stafeto and Linux on AWS machines.",
            anchor: ("xtask/src/main.rs", "Some(\"aws\")"),
        }],
        breaks: &[],
        records: &[
            Record {
                what: "p99 at 36,700 requests/s, stafeto / Linux",
                value: "590 / 496 us",
                date: Some("2026-12-20"),
                machine: "AWS c6g.medium, 1 vCPU (virtualized)",
                from: From::Doc("docs/performance.md", "| Default | 590 | 496 | 818 | 688 |"),
            },
            Record {
                what: "p99.9, stafeto / Linux",
                value: "818 / 688 us",
                date: Some("2026-12-20"),
                machine: "AWS c6g.medium, 1 vCPU (virtualized)",
                from: From::Doc("docs/performance.md", "| Default | 590 | 496 | 818 | 688 |"),
            },
        ],
        failing: None,
        note: "Both systems ran above the network baseline of the instance type, and the client's allowance counter rose in part of the rounds ([performance.md](performance.md#network-baseline)).",
    },
    Claim {
        id: "hardware",
        claim: "No hard real time and no bound on a board is claimed.",
        probes: &[],
        breaks: &[],
        records: &[],
        failing: None,
        note: "A statement of what is missing. No bound in time has been taken on hardware; numbers of the Raspberry Pi 5 are measured, not published.",
    },
];
