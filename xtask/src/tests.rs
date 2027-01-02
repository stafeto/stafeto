// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The tests of the root of xtask (`main.rs`).

#[test]
fn posix_ipc_counts_instructions_on_one_cpu_or_in_the_steps_run() {
    assert!(ipc_under_icount(false, 1));
    assert!(ipc_under_icount(true, 1));
    assert!(ipc_under_icount(true, 2));
    assert!(!ipc_under_icount(false, 2));
    assert!(!ipc_under_icount(false, 4));
}

const HZ: u64 = 24_000_000;

fn run(idle: u64, lower: u64) -> S5xRun {
    S5xRun {
        idle,
        lower,
        hz: HZ,
    }
}

/// The ticks of the counter the guest names become nanoseconds: 41.67 ns a tick at 24 MHz.
#[test]
fn the_s5x_ticks_are_nanoseconds_of_the_counter_the_guest_names() {
    assert_eq!(
        counter_hz(
            "smp measure: S5x: median 53 ticks, p99 1, longest 2 of 100 (counter 24000000 Hz)"
        ),
        Some(HZ)
    );
    assert_eq!(ticks_ns(24, HZ), 1_000);
    assert!(run(199, 55).passes((9_150, 2_550)));
    assert!(!run(199, 62).passes((9_150, 2_550)));
    // The same ticks of a 62.5 MHz counter are 16 ns each.
    let slow = S5xRun {
        idle: 199,
        lower: 62,
        hz: 62_500_000,
    };
    assert!(slow.passes((9_150, 2_550)));
}

const LIMITS: Option<(u64, u64)> = Some((9_150, 2_550));
fn quiet() -> Option<f64> {
    Some(1.0)
}

/// The lowest median of the runs is judged: a slow first run and a fast second pass.
#[test]
fn the_s5x_step_judges_the_lowest_of_three_runs() {
    let mut more = vec![run(199, 53)].into_iter();
    let out = s5x_step(
        LIMITS,
        run(480, 126),
        || Ok(more.next().unwrap()),
        quiet,
        || {},
    )
    .unwrap();
    assert_eq!(out, S5xOutcome::Passed(vec![run(480, 126), run(199, 53)]));
    // Three slow runs are past.
    let mut slow = vec![run(480, 126), run(480, 113)].into_iter();
    let out = s5x_step(
        LIMITS,
        run(480, 120),
        || Ok(slow.next().unwrap()),
        quiet,
        || {},
    )
    .unwrap();
    assert!(matches!(out, S5xOutcome::Past(r) if r.len() == 3));
    // The lowest of each row counts, from different runs.
    let mut mixed = vec![run(199, 126)].into_iter();
    let out = s5x_step(
        LIMITS,
        run(480, 53),
        || Ok(mixed.next().unwrap()),
        quiet,
        || {},
    )
    .unwrap();
    assert!(matches!(out, S5xOutcome::Passed(r) if r.len() == 2));
}

/// The runs stop at the first that passes.
#[test]
fn the_s5x_step_stops_at_the_first_run_that_passes() {
    let out = s5x_step(
        LIMITS,
        run(199, 53),
        || panic!("a run after a pass"),
        quiet,
        || {},
    )
    .unwrap();
    assert_eq!(out, S5xOutcome::Passed(vec![run(199, 53)]));
}

/// A load of 4 or more is waited for; when it stays the result is unjudged (a failure of the
/// run), when it falls the first run is dropped and the step measures again.
#[test]
fn the_s5x_step_is_unjudged_on_a_load_that_stays() {
    let mut waits = 0;
    let out = s5x_step(
        LIMITS,
        run(199, 53),
        || panic!("measured on a loaded host"),
        || Some(4.5),
        || waits += 1,
    )
    .unwrap();
    assert_eq!(out, S5xOutcome::Unjudged);
    assert_eq!(waits, S5X_WAIT_STEPS);
    let mut loads = vec![Some(5.0), Some(3.0)].into_iter();
    let mut fresh = vec![run(190, 52)].into_iter();
    let out = s5x_step(
        LIMITS,
        run(199, 53),
        || Ok(fresh.next().unwrap()),
        || loads.next().unwrap_or(Some(3.0)),
        || {},
    )
    .unwrap();
    assert_eq!(out, S5xOutcome::Passed(vec![run(190, 52)]));
}

/// A machine without a limit (GICv2) prints its run and measures no more.
#[test]
fn the_s5x_step_prints_a_machine_without_a_limit() {
    let out = s5x_step(
        None,
        run(900, 500),
        || panic!("a second run"),
        || Some(9.0),
        || {},
    )
    .unwrap();
    assert_eq!(out, S5xOutcome::PrintOnly(vec![run(900, 500)]));
    assert_eq!(S5X_HVF_NS[1], ("HVF GICv2", None));
}

/// A finished image file passes only when every program that holds `uname` says the commit:
/// `dev`, another commit, or no program at all refuse it (issue 1265).
#[test]
fn a_release_image_names_the_commit_in_uname() {
    let dir = std::env::temp_dir().join(format!("build-name-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("boot.img");
    let check = |programs: &[&[u8]]| {
        let names = ["init", "libc.so", "busybox"];
        let files: Vec<(&str, &[u8])> = names.into_iter().zip(programs.iter().copied()).collect();
        std::fs::write(&path, bootimg::write::image(&files).unwrap()).unwrap();
        super::image_has_build_name(&path, "0123abcd")
    };
    let good: &[u8] = b"..stafeto-build=0123abcd\0\0..";
    check(&[b"init", good, good]).unwrap();
    for stale in [
        b"..stafeto-build=dev\0\0.." as &[u8],
        b"..stafeto-build=89abcdef\0..",
    ] {
        let e = check(&[b"init", good, stale]).unwrap_err();
        assert!(e.contains("says build"), "{e}");
    }
    let e = check(&[b"init", b"no uname here"]).unwrap_err();
    assert!(e.contains("names its build"), "{e}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn image_layering_wants_layerd_and_an_init_with_the_mark() {
    let mark: &[u8] = b"..stafeto-layered-root..";
    let make = |init: &[u8], layerd: bool| {
        let mut files: Vec<(&str, &[u8])> = vec![("init", init)];
        if layerd {
            files.push(("layerd", b"x"));
        }
        bootimg::write::image(&files).unwrap()
    };
    let layered = make(mark, true);
    let plain = make(b"init without the mark", false);
    assert!(super::layering_of(&layered, "i", true).is_ok());
    assert!(super::layering_of(&plain, "i", false).is_ok());
    for (image, layered_wanted) in [(&plain, true), (&layered, false)] {
        assert!(
            super::layering_of(image, "i", layered_wanted)
                .unwrap_err()
                .contains("STAFETO_LAYERED_ROOT=0")
        );
    }
    // Half of the pair is no layered image: init with the mark and no layerd, and the reverse.
    for half in [make(mark, false), make(b"no mark", true)] {
        assert!(super::layering_of(&half, "i", true).is_err());
        assert!(super::layering_of(&half, "i", false).is_err());
    }
}

#[test]
fn the_layered_image_of_ec2_has_the_layer_service_its_table_and_the_measurement() {
    let plain = super::aws_program_list(false, false);
    assert!(plain.iter().all(|p| p.0 != "layerd" && p.0 != "layer-time"));
    // The console feed of `cwrelay` is on in every image of EC2.
    assert_eq!(plain[0].3, ["table-aws", "uart-mirror"]);
    let layered = super::aws_program_list(true, true);
    // Init is built with the table of EC2 and the layered root, which picks the table with the
    // layer service after the data file service (`init::table::aws::TABLE_LAYERED`).
    assert_eq!(layered[0].0, "init");
    assert_eq!(layered[0].3, ["table-aws", "layered-root", "uart-mirror"]);
    let at = |n: &str| layered.iter().position(|p| p.0 == n);
    let (datafs, layerd, datakey) = (at("datafsd"), at("layerd"), at("datakey"));
    assert!(
        datafs < layerd && layerd < datakey,
        "{datafs:?} {layerd:?} {datakey:?}"
    );
    assert!(at("layer-time").is_some());
    // The files of the measurement name programs the list has, and the boot script runs the
    // script that starts the program.
    let files = super::rootfs::layer_time_files();
    for f in &files {
        if let Some(super::rootfs::Source::Elf(program)) = f.source {
            assert!(at(program).is_some(), "{} names {program}", f.path);
        }
    }
    for path in [
        "/bin/layer-time",
        "/etc/rc.d/layer-time",
        "/usr/share/layer-time/small",
        "/usr/share/layer-time/medium",
        "/usr/share/layer-time/big",
        "/usr/share/layer-time/trunc",
    ] {
        assert!(files.iter().any(|f| f.path == path), "{path}");
    }
    let rc = include_str!("../../tools/rc/rc");
    let list = rc.lines().find(|l| l.starts_with("for name in ")).unwrap();
    assert!(
        list.split_whitespace()
            .any(|w| w.trim_end_matches(';') == "layer-time")
    );
    let script = include_str!("../../tools/rc/layer-time");
    assert!(script.contains("/bin/layer-time"));
    assert!(at("layer-names").is_some());
    let layerd = layered.iter().find(|p| p.0 == "layerd").unwrap();
    assert_eq!(layerd.3, ["probe-restart", "hold-lines"]);
    // The layer service of the EC2 table has a program to start.
    assert!(
        layered
            .iter()
            .any(|p| p.0 == "layerd" && p.1 == "layerd" && p.2 == super::LAYERD_STACK_SIZE)
    );
}

/// The probe that kills instances of the layer service in a row (`probe-die-first-request`)
/// lives in one module of the service behind its feature, and the file `/.probe/die-count` it
/// reads and writes is named nowhere else: a shipped image has neither the code nor the file.
#[test]
fn the_probe_that_kills_instances_in_a_row_stays_out_of_shipped_images() {
    let root = super::root();
    let lib = std::fs::read_to_string(root.join("services/layerd/src/lib.rs")).unwrap();
    assert!(
            lib.contains("#[cfg(any(feature = \"probe-die-first-request\", feature = \"probe-poison\"))]\npub mod probedie;"),
            "the module is not behind its feature"
        );
    let mut named_in = Vec::new();
    for entry in std::fs::read_dir(root.join("services/layerd/src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs")
            && std::fs::read_to_string(&path)
                .unwrap()
                .contains(".probe/die-count")
        {
            named_in.push(path.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    assert_eq!(named_in, ["probedie.rs"]);
    // The uses in the service are behind the feature too.
    let main = std::fs::read_to_string(root.join("services/layerd/src/main.rs")).unwrap();
    for (use_site, feature) in [
        ("probedie::arm", "probe-die-first-request"),
        ("probedie::names_trigger", "probe-die-first-request"),
        ("probedie::names_poison", "probe-poison"),
    ] {
        let at = main.find(use_site).unwrap();
        assert!(
            main[..at]
                .lines()
                .rev()
                .take(8)
                .any(|l| l.contains(feature)),
            "{use_site} is not behind the feature"
        );
    }
}

/// The filter of the stalls in the test of the poll: the line of the probe kernel gives the
/// windows judged and stalled, the stall line of a window that did not count is no late window,
/// and more than 5 percent of stalls (or no window) fails the run.
#[test]
fn the_stalled_windows_are_filtered_and_their_share_is_guarded() {
    let lines: Vec<String> = [
        "idle poll  an interrupt was pending at the end of the window",
        "idle poll  a stall of 20000 ticks lay before the look: not counted",
        "idle poll  a stall of 90000 ticks lay before the look: not counted",
        "idle poll  windows judged 3000, stalled 120",
    ]
    .map(String::from)
    .to_vec();
    // Only the line of a window with no stall counts against the kernel.
    assert_eq!(super::late_windows(&lines), 1);
    assert_eq!(super::window_counts(&lines), Some((3000, 120)));
    assert_eq!(super::window_counts(&lines[..3]), None);
    // 5 percent is the limit: 150 of 3000 passes, 151 fails, and no window fails.
    assert!(super::check_stalls(3000, 150).is_ok());
    let over = super::check_stalls(3000, 151).unwrap_err();
    assert!(
        over.contains("151 of 3000") && over.starts_with(super::ci::TIMING_MARK),
        "{over}"
    );
    assert!(super::check_stalls(0, 0).is_err());
    // A quiet host judges few windows: two stalls among 23 pass, three fail (13 percent).
    assert!(super::check_stalls(23, 2).is_ok());
    assert!(super::check_stalls(23, 3).is_err());
    // A kernel that lengthens every window shows as all stalls.
    assert!(super::check_stalls(3000, 3000).is_err());
}

/// The features `probe-restart` and `hold-lines` of the layer service and the program
/// `layer-names` are in the image of the measurement alone: the shipped image (layered by
/// default), the plain one and the images of the try-out and of the probes have none of them.
#[test]
fn the_features_and_the_program_of_the_measurement_stay_out_of_other_images() {
    let check = |programs: &[super::ImageProgram], which: &str| {
        assert!(
            programs.iter().all(|p| p.0 != "layer-names"),
            "{which}: layer-names"
        );
        for p in programs
            .iter()
            .filter(|p| p.1 == "layerd" || p.1 == "datafsd")
        {
            assert!(p.3.is_empty(), "{which}: {} has {:?}", p.1, p.3);
        }
        assert!(
            programs.iter().all(|p| {
                !p.3.contains(&"hold-lines")
                    && !p.3.contains(&"probe-restart")
                    && !p.3.contains(&"probe-die-first-request")
                    && !p.3.contains(&"probe-die-slow")
                    && !p.3.contains(&"probe-poison")
            }),
            "{which}: a feature of the measurement"
        );
        // The image of the CPU time of a request (`aws image --cost`) alone has these.
        assert!(
            programs
                .iter()
                .all(|p| !p.3.contains(&"cost") && !p.3.contains(&"profile")),
            "{which}: the features of the cost measurement"
        );
    };
    check(&super::aws_program_list(false, false), "plain");
    check(&super::aws_program_list(true, false), "shipped");
    check(&super::aws_qemu_program_list(false, false), "plain try-out");
    check(
        &super::aws_qemu_program_list(true, false),
        "layered try-out",
    );
    // The timed list has them, and the QEMU twin of it too.
    for list in [
        super::aws_program_list(true, true),
        super::aws_qemu_program_list(true, true),
    ] {
        assert!(list.iter().any(|p| p.0 == "layer-names"));
        let layerd = list.iter().find(|p| p.1 == "layerd").unwrap();
        assert_eq!(layerd.3, ["probe-restart", "hold-lines"]);
        let datafs = list.iter().find(|p| p.1 == "datafsd").unwrap();
        assert_eq!(datafs.3, ["wake-stats", "probe-restart"]);
    }
    // The large volume, its file to copy up and the marker of the script come with the variable of
    // the large volume alone.
    assert!(
        !super::rootfs::layer_time_files()
            .iter()
            .any(|f| f.path == "/usr/share/layer-time/copy-me")
    );
    let rootfs = include_str!("rootfs.rs");
    assert!(rootfs.contains("if crate::layer_big() {\n        files.push(data("));
    assert!(rootfs.contains("if crate::layer_big() {\n                        files.push(of(\n                            \"/etc/layer-time-big\""));
    let aws = include_str!("aws.rs");
    assert!(aws.contains("if crate::layer_big() {"));
    // The image gets the program's file from `layer_time_files` alone, which only the
    // measurement's variable (`layer_time`) adds.
    assert!(
        super::rootfs::layer_time_files()
            .iter()
            .any(|f| f.path == "/bin/layer-names")
    );
    let rootfs = include_str!("rootfs.rs");
    assert!(rootfs.contains(
        "if crate::layer_time() {\n                    files.extend(layer_time_files());"
    ));
}

/// A build script of programs sees a fixed `SOURCE_DATE_EPOCH` (also
/// over a value the caller has set) and `PYTHONHASHSEED=0`; the
/// environment of xtask is not touched.
#[test]
fn a_build_script_gets_the_fixed_epoch_and_hash_seed() {
    let cmd = super::build_script("tools/build-x.py");
    let envs: std::collections::BTreeMap<_, _> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(envs["SOURCE_DATE_EPOCH"].as_deref(), Some("1767225600"));
    assert_eq!(envs["PYTHONHASHSEED"].as_deref(), Some("0"));
    assert_eq!(cmd.get_program(), "python3");
    // 2026-01-01 00:00:00 UTC.
    assert_eq!(
        super::PROGRAM_EPOCH.parse::<u64>().unwrap(),
        56 * 365 * 86_400 + 14 * 86_400
    );
}
#[test]
fn the_heavy_tests_of_datafs_run_alone_and_the_others_skip_them() {
    let [rest, heavy] = datafs_test_runs();
    assert!(heavy.windows(2).any(|w| w == ["--test-threads", "1"]));
    for name in DATAFS_HEAVY_TESTS {
        assert!(rest.windows(2).any(|w| w[0] == "--skip" && w[1] == name));
        assert!(heavy.iter().any(|a| a == name));
        assert!(!rest.iter().any(|a| a == name) || rest.contains(&"--skip".to_owned()));
    }
    assert!(!heavy.iter().any(|a| a == "--skip"));
    // Each name is a test of the crate: the module's file has the function.
    for name in DATAFS_HEAVY_TESTS {
        let (module, test) = name.split_once("::").unwrap();
        let text =
            std::fs::read_to_string(root().join("lib/datafs/src").join(format!("{module}.rs")))
                .unwrap();
        assert!(text.contains(&format!("fn {test}(")), "{name}");
    }
}

#[test]
fn the_deep_jobs_of_datafs_run_every_test_and_every_break_once() {
    let [rest, _] = datafs_test_runs();
    let runs: Vec<Vec<String>> = (0..3).flat_map(datafs_deep_runs).collect();
    assert!(runs.contains(&rest));
    for name in DATAFS_HEAVY_TESTS {
        let holds = runs
            .iter()
            .filter(|run| !run.iter().any(|a| a == "--skip"))
            .flatten()
            .filter(|a| *a == name)
            .count();
        assert_eq!(holds, 1, "{name}");
    }
    let dealt: Vec<usize> = DATAFS_DEEP_BREAKS.iter().cloned().flatten().collect();
    assert_eq!(dealt, (0..DATAFS_BREAKS.len()).collect::<Vec<_>>());
}

#[test]
fn datafs_breaks_runs_every_break_or_the_ones_named() {
    assert_eq!(
        datafs_breaks_chosen(&[]).unwrap().len(),
        DATAFS_BREAKS.len()
    );
    let two = [
        "break-datafs-sync".to_owned(),
        "break-datafs-trust-prog".to_owned(),
    ];
    let chosen = datafs_breaks_chosen(&two).unwrap();
    assert_eq!(
        chosen.iter().map(|b| b.0).collect::<Vec<_>>(),
        ["break-datafs-sync", "break-datafs-trust-prog"]
    );
    let wrong = ["break-datafs-none".to_owned()];
    assert!(
        datafs_breaks_chosen(&wrong)
            .unwrap_err()
            .contains("break-datafs-none")
    );
}

/// No source file of xtask starts a `tools/build-*.py` (or the script of
/// a package) without `build_script`: the environment would be missing.
#[test]
fn every_build_script_is_started_through_build_script() {
    let needle = format!("Command::new(\"{}\")", "python3");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (at, _) in text.match_indices(&needle) {
            seen += 1;
            let rest = &text[at..];
            let statement = &rest[..rest.find(';').unwrap_or(rest.len())];
            assert!(
                !statement.contains("tools/build-") && !statement.contains("package.build"),
                "{}: a build script is started without build_script: {statement}",
                path.display()
            );
        }
    }
    assert!(seen > 5, "the scan found {seen} starts of python3");
}

/// The table of the static package programs and PACKAGE_PROGRAMS agree: a
/// program without the feature `dynamic` is in the table, with a stack,
/// and the table names no other.
#[test]
fn the_static_programs_are_those_without_the_dynamic_feature() {
    let statics: Vec<&str> = super::PACKAGE_PROGRAMS
        .iter()
        .filter(|p| !super::is_dynamic(p.3))
        .map(|p| p.0)
        .collect();
    let listed: Vec<&str> = super::STATIC_PROGRAMS.iter().map(|p| p.0).collect();
    assert_eq!(statics, listed);
    assert!(super::STATIC_PROGRAMS.iter().all(|p| p.1 >= 64 * 1024));
    assert_eq!(super::static_stack("lvgl-demo"), Some(262_144));
    assert_eq!(super::static_stack("curl"), None);
}

/// An ELF file of the program headers `types` (type, memory size).
fn elf_with(types: &[(u32, u64)]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64 + 56 * types.len()];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&(types.len() as u16).to_le_bytes());
    for (i, (kind, memsz)) in types.iter().enumerate() {
        let at = 64 + 56 * i;
        bytes[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 40..at + 48].copy_from_slice(&memsz.to_le_bytes());
    }
    bytes
}

/// The checks of a static program's headers: no interpreter, no dynamic
/// section, and the stack segment the build script asked for.
#[test]
fn a_static_program_has_no_dynamic_section_and_its_stack() {
    const LOAD: u32 = 1;
    const DYNAMIC: u32 = 2;
    const INTERP: u32 = 3;
    const STACK: u32 = 0x6474_e551;
    let good = elf_with(&[(LOAD, 0), (STACK, 262_144)]);
    assert!(super::static_headers(&good, 262_144).is_ok());
    let error =
        super::static_headers(&elf_with(&[(INTERP, 0), (STACK, 262_144)]), 262_144).unwrap_err();
    assert!(error.contains("PT_INTERP"), "{error}");
    let error =
        super::static_headers(&elf_with(&[(DYNAMIC, 0), (STACK, 262_144)]), 262_144).unwrap_err();
    assert!(error.contains("DT_NEEDED"), "{error}");
    let error =
        super::static_headers(&elf_with(&[(LOAD, 0), (STACK, 65_536)]), 262_144).unwrap_err();
    assert!(error.contains("65536 bytes, 262144 expected"), "{error}");
    let error = super::static_headers(&elf_with(&[(LOAD, 0)]), 262_144).unwrap_err();
    assert!(error.contains("no stack segment"), "{error}");
    assert!(super::static_headers(b"not an elf", 1).is_err());
}

/// A file that holds the build directory's path is refused, one that does
/// not is passed.
#[test]
fn a_program_that_holds_the_build_directory_is_refused() {
    let dir = std::env::temp_dir().join(format!("xtask-build-path-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.canonicalize().unwrap();
    let clean = dir.join("clean");
    let dirty = dir.join("dirty");
    std::fs::write(&clean, b"\x7fELF no path here").unwrap();
    std::fs::write(&dirty, format!("a {}/src/x.c b", root.display())).unwrap();
    assert!(no_build_path(&clean, &root).is_ok());
    let error = no_build_path(&dirty, &root).unwrap_err();
    assert!(
        error.contains("holds the build directory's path"),
        "{error}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn release_refuses_private_capture_programs() {
    for features in [&[][..], &["timeline"][..]] {
        assert!(
            release_programs_check(&[("capture", "pc-capture", SVC_STACK_SIZE, features)]).is_err()
        );
    }
    assert!(release_programs_check(&[("obj-watch", "obj-watch", SVC_STACK_SIZE, &[])]).is_err());
    let table: &[&str] = &["table-aws", "obj-watch"];
    assert!(release_programs_check(&[("init", "init", INIT_STACK_SIZE, table)]).is_err());
    release_programs_check(aws_programs()).unwrap();
}

/// The command `logburst` is for the probes: no release image list has
/// a program built with the feature `log-burst`.
/// The radio's power service is in the image of its probe and of `pi5 --radio` alone.
#[test]
fn no_release_image_has_the_radio() {
    for programs in [
        crate::pi5::programs(),
        crate::pi5::shell_net_programs(),
        crate::pi5::gpio_programs(),
    ] {
        assert!(programs.iter().all(|p| p.1 != "radio-power"
            && p.1 != "bthci-service"
            && p.1 != "wlan"
            && !p.3.contains(&"pi5-radio")
            && !p.3.contains(&"pi5-wlan")));
    }
    assert!(
        crate::radio_power::board_programs()
            .iter()
            .any(|p| p.1 == "radio-power" && p.3 == ["probe"])
    );
    assert!(
        crate::pi5::radio_programs()
            .iter()
            .any(|p| p.1 == "radio-power" && p.3.is_empty())
    );
    assert!(
        crate::pi5::radio_programs()
            .iter()
            .any(|p| p.1 == "bthci-service" && p.3.is_empty())
    );
    // Both images of the board arm the kernel's watchdog over init.
    for programs in [
        crate::pi5::radio_programs(),
        crate::radio_power::board_programs(),
    ] {
        assert!(crate::armed::is_armed(programs), "an unarmed radio image");
    }
}

#[test]
fn no_release_image_has_the_log_burst_shell() {
    let lists: [(&str, &[super::ImageProgram]); 4] = [
        (
            "boot-base.img",
            super::base_image::programs(super::base_image::BASE_IMAGE),
        ),
        (
            "boot-full.img",
            super::base_image::programs(super::base_image::FULL_IMAGE),
        ),
        ("boot-aws.img", super::aws_programs()),
        ("SHELL_SERVICES", &super::SHELL_SERVICES),
    ];
    for (name, list) in lists {
        for program in list {
            assert!(
                !program.3.contains(&"log-burst"),
                "{name} holds {} built with log-burst",
                program.0
            );
        }
    }
    // The images that carry the probes' shell are the ones that say so.
    assert!(
        super::BOOT_PROGRAMS
            .iter()
            .any(|p| p.3.contains(&"log-burst"))
    );
}

/// The feature `whole-card` of the SD card service gives its clients every partition of the
/// card: the images of `pi5 --sd-read` have it, and no release image does.
#[test]
fn no_release_image_serves_the_whole_sd_card() {
    let lists: [&[super::ImageProgram]; 5] = [
        super::base_image::programs(super::base_image::BASE_IMAGE),
        super::base_image::programs(super::base_image::FULL_IMAGE),
        super::aws_programs(),
        super::pi5::shell_net_programs(),
        &super::SHELL_SERVICES,
    ];
    for list in lists {
        release_programs_check(list).unwrap();
        for program in list {
            assert!(!program.3.contains(&"whole-card"), "{}", program.0);
        }
    }
    assert!(release_programs_check(super::pi5::sd_read_programs()).is_err());
}

/// The check of the burst of the console probes: whole and in order
/// passes; a missing line, a swapped pair and a mark of lost records
/// fail.
#[test]
fn the_burst_check_wants_every_line_in_order_and_no_mark() {
    let all: Vec<String> = (0..super::LOG_BURST).map(super::burst_line).collect();
    assert!(burst_whole(&all).is_ok());
    let mut with_noise = all.clone();
    with_noise.insert(7, "uart: something else".into());
    assert!(burst_whole(&with_noise).is_ok());
    let mut gap = all.clone();
    gap.remove(40);
    assert!(burst_whole(&gap).unwrap_err().contains("missing [40]"));
    let mut swapped = all.clone();
    swapped.swap(3, 4);
    assert!(burst_whole(&swapped).is_err());
    let mut marked = all;
    marked.insert(10, "[kernel log: 3 records lost]".into());
    assert!(burst_whole(&marked).unwrap_err().contains("lost records"));
}

#[test]
fn the_release_cases_of_the_page_probe_need_their_markers_and_read_their_steps() {
    let set = (9u64 << 48 | 64 << 8).to_string();
    let close = (10u64 << 48 | 1954 << 16 | 1890).to_string();
    let marker = |text: &str| text.to_owned();
    let lines = vec![
        marker(
            "posix-procs: fragmented lock pages unlock of the whole file: begin, 64 paid pages, 64 records of a live PID=7",
        ),
        format!("service step: 2 kind 50 17000 ticks detail {set} preempts 1"),
        marker(
            "posix-procs: fragmented lock pages unlock of the whole file: end, all 64 pages released",
        ),
        marker(
            "posix-procs: fragmented lock pages close of the descriptor: begin, 64 paid pages, 64 records of a live PID=8",
        ),
        format!("service step: 2 kind 49 16000 ticks detail {close}"),
        marker(
            "posix-procs: fragmented lock pages close of the descriptor: end, all 64 pages released",
        ),
        marker(
            "posix-procs: fragmented lock pages ready: 64 paid pages, 64 records, PID=9 root=1:1",
        ),
    ];
    assert_eq!(fragment_release_report(&lines), Ok(()));
    // A case that did not end is an error.
    let missing: Vec<String> = lines
        .iter()
        .filter(|l| !l.contains("close of the descriptor: end"))
        .cloned()
        .collect();
    assert!(
        fragment_release_report(&missing)
            .unwrap_err()
            .contains("close of the descriptor")
    );
    assert_eq!(lock_set_detail(9 << 48 | 64 << 8), Some((64, 0)));
    assert_eq!(
        lock_close_detail(10 << 48 | 1954 << 16 | 1890),
        Some((1954, 1890))
    );
    assert_eq!(lock_set_detail(10 << 48), None);
}

#[test]
fn a_ram_step_past_the_bound_fails_and_one_past_the_margin_only_warns() {
    let bound = super::net_probe::STEP_MAX;
    let margin = super::net_probe::STEP_MARGIN;
    assert_eq!((margin, bound), (16_500, 18_369));
    let at_bound = [(65, bound, 3), (50, bound, 0)];
    assert!(super::ram_step_verdict("pages", &at_bound).is_ok());
    let past = [(65, bound + 1, 3), (50, 9_000, 0)];
    let error = super::ram_step_verdict("pages", &past).unwrap_err();
    assert!(
        error.contains("kind 65") && error.contains("18369"),
        "{error}"
    );
    // The lock request passes with a warning above the margin and fails above the bound.
    let request = [(65, 100, 0), (50, margin + 1, 0)];
    assert!(super::ram_step_verdict("pages", &request).is_ok());
    let request = [(65, 100, 0), (50, bound + 1, 0)];
    let error = super::ram_step_verdict("pages", &request).unwrap_err();
    assert!(
        error.contains("kind 50") && error.contains("18369"),
        "{error}"
    );
    let lines = super::net_probe::margin_lines("pages", &[(65, 100, 0), (50, margin + 1, 0)]);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("warning:") && l.contains("kind 50"))
    );
    let warned = super::net_probe::margin_lines("pages", &[(65, margin + 1, 3), (50, margin, 0)]);
    assert_eq!(
        warned.iter().filter(|l| l.starts_with("warning:")).count(),
        1
    );
    assert!(warned[1].contains("kind 65"));
}

#[test]
fn lock_budget_requires_actual_measurements() {
    let measured = [(50, 16_500, 0), (65, 18_336, 0)];
    assert!(super::check_lock_steps("pages", &measured, &[50, 65]).is_ok());
    assert!(super::check_lock_steps("pages", &[], &[50, 65]).is_err());
    assert!(super::check_lock_steps("pages", &measured[..1], &[50, 65]).is_err());
    let zero = [(50, 0, 0), (65, 15_419, 0)];
    assert!(super::check_lock_steps("pages", &zero, &[50, 65]).is_err());
    let over = [(50, super::RAM_STEP_MAX + 1, 0), (65, 15_419, 0)];
    assert!(super::check_lock_steps("pages", &over, &[50, 65]).is_err());
}

/// The starvation line of the probe: the figures of three repeats, and the least of them in the
/// words before "; repeats:".
fn starvation_text(
    took: [u64; 3],
    alone: [u64; 3],
    restarts: [u32; 3],
    finished: [&str; 3],
    requests: [u32; 3],
    alone_requests: [u32; 3],
) -> String {
    let join = |v: &[String]| v.join(" ");
    let nums = |v: &[u64]| join(&v.iter().map(u64::to_string).collect::<Vec<_>>());
    let small = |v: &[u32]| join(&v.iter().map(u32::to_string).collect::<Vec<_>>());
    format!(
        "posix-procs: names starvation: rmdir in a table of 382 names against a loop of utimensat: \
             {} restarts, finished within 10 s: {}, took {} ticks, alone {} ticks, requests {}, alone \
             requests {}; repeats: restarts {}; finished {}; took {}; alone {}; requests {}; alone \
             requests {}",
        restarts.iter().max().unwrap(),
        if finished.iter().all(|w| *w == "yes") {
            "yes"
        } else {
            "no"
        },
        took.iter().min().unwrap(),
        alone.iter().min().unwrap(),
        requests[0],
        alone_requests[0],
        small(&restarts),
        finished.join(" "),
        nums(&took),
        nums(&alone),
        small(&requests),
        small(&alone_requests),
    )
}

#[test]
fn the_starvation_gate_reads_the_least_of_three_and_checks_every_repeat() {
    let ok =
        |t, a| super::starvation_line(&starvation_text(t, a, [0; 3], ["yes"; 3], [10; 3], [10; 3]));
    // The present case: all three well inside 2.5 times.
    assert!(ok([218_444, 230_000, 260_000], [110_180, 112_000, 120_000]).is_ok());
    // One slow repeat among three passes when the least holds (a wave of heartbeats in it).
    assert!(ok([359_762, 271_784, 276_662], [135_663, 140_000, 150_000]).is_ok());
    // The boundary: 2.5 times the least alone passes, one tick more fails.
    assert!(ok([275_450, 400_000, 400_000], [110_180, 111_000, 112_000]).is_ok());
    assert!(ok([275_451, 400_000, 400_000], [110_180, 111_000, 112_000]).is_err());
    // All three slow fails.
    assert!(ok([359_762, 360_000, 370_000], [135_663, 136_000, 137_000]).is_err());
    // A slow figure alone does not pass by a slow least: the least alone is the divisor.
    assert!(ok([300_000, 310_000, 320_000], [100_000, 150_000, 160_000]).is_err());
    // Every repeat is checked for restarts, for the verdict and for the request count.
    let with = |r: [u32; 3], fin: [&str; 3], req: [u32; 3], alone: [u32; 3]| {
        super::starvation_line(&starvation_text(
            [218_444, 230_000, 260_000],
            [110_180, 112_000, 120_000],
            r,
            fin,
            req,
            alone,
        ))
    };
    assert!(with([0; 3], ["yes"; 3], [10; 3], [10; 3]).is_ok());
    assert!(
        with([0, 1, 0], ["yes"; 3], [10; 3], [10; 3]).is_err(),
        "a repeat with a restart"
    );
    assert!(with([0; 3], ["yes", "yes", "no"], [10; 3], [10; 3]).is_err());
    assert!(
        with([0; 3], ["yes"; 3], [10, 11, 10], [10; 3]).is_err(),
        "unequal requests"
    );
    assert!(with([0; 3], ["yes"; 3], [10; 3], [10, 10, 9]).is_err());
    assert!(
        with([0; 3], ["yes"; 3], [0; 3], [0; 3]).is_err(),
        "no requests"
    );
    assert!(with([0; 3], ["yes"; 3], [11; 3], [10; 3]).is_err());
    // A line without the repeats, or with two figures, is refused; so is a least that is not one.
    let good = starvation_text(
        [218_444, 230_000, 260_000],
        [110_180, 112_000, 120_000],
        [0; 3],
        ["yes"; 3],
        [10; 3],
        [10; 3],
    );
    assert!(super::starvation_line(good.split("; repeats:").next().unwrap()).is_err());
    assert!(
        super::starvation_line(&good.replace("took 218444 230000 260000", "took 218444 230000"))
            .is_err()
    );
    assert!(
        super::starvation_line(&good.replace("took 218444 ticks", "took 300000 ticks")).is_err()
    );
}

fn names_log(repeats: &str) -> Vec<String> {
    [
            "posix-procs: names time a missing component: 73 requests, 617628 ticks",
            "posix-procs: names time unlink /tmp/a: 27 requests, 250823 ticks",
            "posix-procs: names time rmdir: 96 requests, 853412 ticks",
            "posix-procs: names time chdir to depth 64: 130 requests, 900000 ticks",
            "posix-procs: names time getcwd at depth 64: 0 requests, 1971 ticks",
            "posix-procs: names time a path of 32 links: 672 requests, 5704952 ticks",
            "posix-procs: names time rename of a directory under a chain 64 deep: 1559 requests, 15679606 ticks",
            "posix-procs: names time rmdir with a full table: 96 requests, 855238 ticks",
            "posix-procs: names thread cost: 28672 bytes (7 pages) for the first thread, 28672 bytes the last, 86016 bytes for 3, stack 20480 bytes",
            &starvation_text([218_444, 230_000, 260_000], [110_180, 112_000, 120_000], [0; 3], ["yes"; 3], [10; 3], [10; 3]),
            "posix-procs: names interference G2: a path of 32 links against a name made and removed in another directory: 0 restarts, finished within 10 s: yes, result 0, took 1356992 ticks, alone 629874 ticks",
            "posix-procs: names interference G2b: a rename against a colliding name in another directory: 0 restarts, finished within 10 s: yes, result 0, took 2900000 ticks, alone 1300000 ticks",
            "posix-procs: names interference G3: the rename of a directory under a chain 64 deep against chmod of a file: 0 restarts, finished within 10 s: yes, result 0, took 2895999 ticks, alone 1308386 ticks",
            "posix-procs: names interference G4: a rename over a name that is made and removed in the same directory: 3042 restarts, finished within 10 s: no, result 0, took 624667089 ticks, alone 145549 ticks",
            "posix-procs: names interference G5: the canonical path of a directory 64 deep against directories that move: 1602 restarts, finished within 10 s: no, result 0, took 625555306 ticks, alone 1172516 ticks",
            repeats,
            "posix-procs: names admission: 24 held renames, JOBS_FULL twice, released one, retry renamed",
            "posix-procs: names volley in directories: 16 processes of 7 threads, 112 renames, all done, the most repeats of JOBS_FULL of one thread 12, the most restarts of one rename 2, the longest rename 25107135 ticks, 177424279 ticks",
            "posix-procs: names volley ok",
            "posix-procs: names gone ok",
            "posix-procs: names bounds commit after 500 rival names: 0 restarts, commit 14000 ticks, baseline 13900 ticks",
            "posix-procs: names bounds reclaim: 1 nodes with pages, backlog 1 -> 2, pages 2 -> 2, commit 12369 ticks, 0 restarts",
            "posix-procs: names bounds reclaim: 32 nodes with pages, backlog 32 -> 33, pages 33 -> 32, commit 12488 ticks, 0 restarts",
            "posix-procs: names bounds ok",
        ]
        .iter()
        .map(|line| (*line).to_owned())
        .collect()
}

#[test]
fn process_memory_requires_measured_ten_percent_reserve() {
    let workload = |used, quota| {
        format!("posix-procs: names workload memory: {used} pages, quota {quota} pages")
    };
    let boundary = |used, quota| {
        format!("posix-procs: names capacity memory: {used} pages, quota {quota} pages")
    };
    assert!(check_process_memory_reserve(&[workload(90, 100)]).is_ok());
    // A process after the first one finds its code there.
    let worker = |process, pages| {
        format!(
            "posix-procs: names worker memory: process {process}, {pages} pages, seven stacks 65536 bytes"
        )
    };
    let with = |line| check_process_memory_reserve(&[workload(90, 100), line]);
    assert!(with(worker(0, 594)).is_ok());
    assert!(with(worker(1, 284)).is_ok());
    assert!(with(worker(1, 285)).is_err());
    // Nine tenths of the quota and SNAPSHOT_BUDGET_GROWTH_PAGES pages more.
    assert!(check_process_memory_reserve(&[workload(612, 640)]).is_ok());
    assert!(check_process_memory_reserve(&[workload(613, 640)]).is_err());
    assert!(check_process_memory_reserve(&[workload(0, 0)]).is_err());
    assert!(check_process_memory_reserve(&[]).is_err());
    assert!(check_process_memory_reserve(&[boundary(99, 100)]).is_err());
    assert!(
        check_process_memory_reserve(&[
            "posix-procs: slow malloc memory: 577 pages, quota 704 pages".into(),
            boundary(99, 100)
        ])
        .is_err()
    );
    assert!(check_process_memory_reserve(&[workload(90, 100), boundary(99, 100)]).is_ok());
    assert!(check_process_memory_reserve(&[workload(90, 100), boundary(101, 100)]).is_err());
    let quota = "posix-procs: names quota: process 3, quota 100 pages, used 95 pages, remaining 5 pages, refused stack 24576 bytes, eighth ordinary stack 65536 bytes";
    assert!(check_process_memory_reserve(&[workload(90, 100), quota.into()]).is_ok());
    assert!(
        check_process_memory_reserve(&[workload(90, 100), quota.replace("24576", "2097152")])
            .is_err()
    );
    assert!(
        check_process_memory_reserve(&[
            workload(90, 100),
            quota.replace("remaining 5", "remaining 6")
        ])
        .is_err()
    );
    assert!(
        check_process_memory_reserve(&[
            "posix-procs: slow malloc memory: 577 pages, quota 704 pages".into()
        ])
        .is_ok()
    );
    assert!(
        check_process_memory_reserve(&["posix-procs: slow malloc memory: 577 pages".into()])
            .is_err()
    );
}

/// The lines of the names volley are all there, the volley ended in 112
/// renames and the separate held-job case exercised refused Start.
#[test]
fn the_names_volley_lines_are_read_strictly() {
    let good = "posix-procs: names volley: 16 processes of 7 threads, 112 renames, all done, the most repeats of JOBS_FULL of one thread 13, the most restarts of one rename 4, the longest rename 99000000 ticks, 6879297680 ticks";
    assert!(super::names_lines(&names_log(good)).is_ok());
    let none = good.replace("thread 13", "thread 0");
    assert!(super::names_lines(&names_log(&none)).is_ok());
    let mut missing_refusal = names_log(&none);
    missing_refusal.retain(|line| !line.contains("names admission:"));
    assert!(super::names_lines(&missing_refusal).is_err());
    let slow_publish: Vec<String> = names_log(good)
        .iter()
        .map(|line| line.replace("commit 14000 ticks", "commit 15401 ticks"))
        .collect();
    assert!(super::names_lines(&slow_publish).is_err());
    let missing_publish_ticks: Vec<String> = names_log(good)
        .iter()
        .map(|line| line.replace(", commit 14000 ticks", ""))
        .collect();
    assert!(super::names_lines(&missing_publish_ticks).is_err());
    // G6: no thread repeats its Start more than 64 times.
    let many = good.replace("thread 13", "thread 65");
    assert!(super::names_lines(&names_log(&many)).is_err());
    let limit = good.replace("thread 13", "thread 64");
    assert!(super::names_lines(&names_log(&limit)).is_ok());
    // A change of the verdict of the starvation line is a change of the
    // expectation: the line that says "no" is refused until the
    // constant says so.
    let mut turned = names_log(good);
    for line in &mut turned {
        if line.contains("names starvation") {
            *line = line.replace("finished within 10 s: yes", "finished within 10 s: no");
        }
    }
    assert!(super::names_lines(&turned).is_err());
    // G2 and G3 end with no restart; G4 and G5 only have to be printed.
    for tag in ["G2", "G2b", "G3"] {
        let mut bad = names_log(good);
        for line in &mut bad {
            if line.contains(&format!("interference {tag}")) {
                *line = line.replace(": 0 restarts", ": 1 restarts");
            }
        }
        assert!(super::names_lines(&bad).is_err(), "{tag}");
    }
    for tag in ["G4", "G5"] {
        let mut without = names_log(good);
        without.retain(|line| !line.contains(&format!("interference {tag}")));
        assert!(super::names_lines(&without).is_err(), "{tag}");
    }
    for prefix in [
        "bounds reclaim: 1 nodes",
        "bounds reclaim: 32 nodes",
        "bounds commit after 500",
    ] {
        let mut missing = names_log(good);
        missing.retain(|line| !line.contains(prefix));
        assert!(super::names_lines(&missing).is_err());
    }
    let extra_page: Vec<String> = names_log(good)
        .iter()
        .map(|line| line.replace("pages 2 -> 2", "pages 2 -> 1"))
        .collect();
    assert!(super::names_lines(&extra_page).is_err());
    let lost_page: Vec<String> = names_log(good)
        .iter()
        .map(|line| line.replace("pages 33 -> 32", "pages 33 -> 33"))
        .collect();
    assert!(super::names_lines(&lost_page).is_err());
    let mut without_bounds = names_log(good);
    without_bounds.retain(|line| !line.contains("names bounds ok"));
    assert!(super::names_lines(&without_bounds).is_err());
    let no_restarts = good.replace("the most restarts of one rename 4, ", "");
    assert!(super::names_lines(&names_log(&no_restarts)).is_err());
    let no_longest = good.replace("the longest rename 99000000 ticks, ", "");
    assert!(super::names_lines(&names_log(&no_longest)).is_err());
    let fewer = good.replace("112 renames, all done", "97 renames");
    assert!(super::names_lines(&names_log(&fewer)).is_err());
    let mut without_row = names_log(good);
    without_row.remove(2);
    assert!(super::names_lines(&without_row).is_err());
    let mut without_volley = names_log(good);
    without_volley.retain(|line| !line.contains("names volley:"));
    assert!(super::names_lines(&without_volley).is_err());
    let mut without_directories = names_log(good);
    without_directories.retain(|line| !line.contains("in directories"));
    assert!(super::names_lines(&without_directories).is_err());
    let mut without_gone = names_log(good);
    without_gone.retain(|line| !line.contains("names gone ok"));
    assert!(super::names_lines(&without_gone).is_err());
    let mut short_directories = names_log(good);
    for line in &mut short_directories {
        if line.contains("in directories") {
            *line = line.replace("112 renames, all done", "97 renames");
        }
    }
    assert!(super::names_lines(&short_directories).is_err());
}

/// The lines of the ash script are checked exactly, in order, after
/// `shell-ready`.
#[test]
fn the_output_of_the_ash_names_script_is_exact() {
    let log = |lines: &[&str]| -> Vec<String> {
        ["boot", "shell-ready"]
            .iter()
            .chain(lines)
            .map(|line| (*line).to_owned())
            .collect()
    };
    assert!(super::expect_ash_names(&log(&super::ASH_NAMES_OUTPUT)).is_ok());
    // A line missing (a `mv` that did not run), another text, another order.
    let mut without = super::ASH_NAMES_OUTPUT.to_vec();
    without.remove(1);
    assert!(super::expect_ash_names(&log(&without)).is_err());
    let mut other = super::ASH_NAMES_OUTPUT.to_vec();
    other[7] = "mode -rw-r--r--";
    assert!(super::expect_ash_names(&log(&other)).is_err());
    let mut swapped = super::ASH_NAMES_OUTPUT.to_vec();
    swapped.swap(0, 1);
    assert!(super::expect_ash_names(&log(&swapped)).is_err());
    assert!(super::expect_ash_names(&["boot".to_owned()]).is_err());
}

#[test]
fn only_names_image_enables_service_signal_pause() {
    use super::*;
    assert_eq!(POSIX_NAMES_PROGRAMS[1].3, &["signal-probe"]);
    for programs in [
        &POSIX_PROCS_PROGRAMS[..],
        &POSIX_LIFETIMES_PROGRAMS[..],
        &POSIX_LOCK_RING_PROGRAMS[..],
        &POSIX_NATIVE_SCOPE_PROGRAMS[..],
        &POSIX_VZ_NATIVE_SCOPE_PROGRAMS[..],
        &POSIX_STEPS_PROGRAMS[..],
    ] {
        assert!(
            programs
                .iter()
                .all(|program| !program.3.contains(&"signal-probe"))
        );
    }
}

fn loader_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

/// A report of a loader that copied a small program, and one of the
/// full-map fork with the request `Regions` of `ticks` at 116 regions.
fn loaders(ticks: u64) -> Vec<String> {
    let mut lines = loader_lines(
        "boot\nloader step: kind 1 900 ticks detail 4096\nloader step: kind 4 5000 ticks detail 4096\nloader step: kind 9 70000 ticks detail 7",
    );
    lines.push("loader step: kind 1 950 ticks detail 4096".into());
    lines.push("loader step: kind 4 5200 ticks detail 4096".into());
    lines.push(format!("loader step: kind 8 {ticks} ticks detail 116"));
    lines.push("loader step: kind 9 91000 ticks detail 116".into());
    lines.push("posix-procs: steps: fork with 112 one page mappings".into());
    lines
}

#[test]
fn the_loader_reports_split_where_the_kinds_stop_rising() {
    let reports = loader_reports(&loaders(5000));
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0], [(1, 900, 4096), (4, 5000, 4096), (9, 70000, 7)]);
    assert_eq!(reports[1].len(), 4);
    assert_eq!(reports[1][2], (8, 5000, 116));
}

#[test]
fn regions_of_the_full_map_stay_under_nine_tenths_of_b() {
    check_loader_steps(&loaders(5000)).unwrap();
    check_loader_steps(&loaders(TERM_B * 9 / 10)).unwrap();
    let error = check_loader_steps(&loaders(TERM_B * 9 / 10 + 1)).unwrap_err();
    assert!(error.contains("step Regions took 18370 ticks"), "{error}");
    // The report of a fork with the map not full does not stand for it.
    let mut few = loaders(5000);
    few.retain(|l| !l.contains("kind 8"));
    assert!(
        check_loader_steps(&few)
            .unwrap_err()
            .contains("did not copy")
    );
    let mut short = loaders(5000);
    short.retain(|l| !l.contains("fork with"));
    assert!(
        check_loader_steps(&short)
            .unwrap_err()
            .contains("did not run")
    );
    // The longest request of a full copy may come before the last
    // regions: a report with fewer held stands, under the limit.
    let mut shorter = loaders(5000);
    for l in &mut shorter {
        *l = l.replace(
            "kind 8 5000 ticks detail 116",
            "kind 8 5000 ticks detail 92",
        );
    }
    check_loader_steps(&shorter).unwrap();
    // A map that was not full does not stand for the copy.
    let mut partial = loaders(5000);
    for l in &mut partial {
        *l = l.replace(
            "fork with 112 one page mappings",
            "fork with 60 one page mappings",
        );
    }
    assert!(
        check_loader_steps(&partial)
            .unwrap_err()
            .contains("full map had 60")
    );
}

#[test]
fn lifetime_probe_has_its_own_process_and_program_features() {
    let manifest = include_str!("../../tests/posix-procs/Cargo.toml");
    let mut close_features: Vec<_> = manifest
        .lines()
        .filter(|line| line.contains("posix-abi/close-probe"))
        .map(|line| line.split_once(" = ").unwrap().0)
        .collect();
    close_features.sort_unstable();
    assert_eq!(close_features, ["lifetime-probe"]);
    assert_eq!(POSIX_LIFETIMES_PROGRAMS[1].3, &["lifetime-probe", "steps"]);
    assert_eq!(POSIX_LIFETIMES_PROGRAMS[3].3, &["lifetime-probe"]);
    assert_eq!(POSIX_LIFETIMES_PROGRAMS[5].3, &["lifetime-probe"]);
    assert_eq!(
        &POSIX_LOCK_RING_PROGRAMS[1..],
        &POSIX_LIFETIMES_PROGRAMS[1..]
    );
    assert_eq!(POSIX_LOCK_RING_PROGRAMS[0].3, &["table-posix-lock-ring"]);
    for programs in [
        &POSIX_PROCS_PROGRAMS[..],
        &POSIX_NAMES_PROGRAMS[..],
        &POSIX_NATIVE_SCOPE_PROGRAMS[..],
        &POSIX_VZ_NATIVE_SCOPE_PROGRAMS[..],
        &POSIX_STEPS_PROGRAMS[..],
        &POSIX_FILES_PROGRAMS[..],
    ] {
        assert!(
            programs
                .iter()
                .all(|program| !program.3.contains(&"lifetime-probe"))
        );
    }
}

#[test]
fn native_images_keep_the_loader_pool_and_both_platforms() {
    use super::*;
    assert_eq!(POSIX_NATIVE_SCOPE_PROGRAMS.len(), 11);
    assert_eq!(POSIX_VZ_NATIVE_SCOPE_PROGRAMS.len(), 12);
    for (index, expected) in POSIX_PROCS_PROGRAMS.iter().enumerate() {
        if index != 5 {
            assert_eq!(POSIX_NATIVE_SCOPE_PROGRAMS[index], *expected);
        }
    }
    assert_eq!(
        POSIX_NATIVE_SCOPE_PROGRAMS[5].3,
        &["pending-open", "native-scopes-launcher"]
    );
    assert_eq!(
        POSIX_VZ_NATIVE_SCOPE_PROGRAMS[0].3,
        &["table-posix-native-vz"]
    );
    assert_eq!(
        &POSIX_VZ_NATIVE_SCOPE_PROGRAMS[1..11],
        &POSIX_NATIVE_SCOPE_PROGRAMS[1..]
    );
    assert_eq!(
        POSIX_VZ_NATIVE_SCOPE_PROGRAMS[11],
        ("virtio-console", "virtio-console", UART_STACK_SIZE, &[][..])
    );
    for name in [
        "boot-posix-native-scopes.img",
        "boot-posix-native-scopes-vz.img",
    ] {
        let files = rootfs::files_of(name);
        let native = files
            .iter()
            .find(|file| file.path == "/bin/native-scopes")
            .unwrap();
        assert_eq!(native.mode, 0o755);
        assert_eq!(
            native.source.as_ref().and_then(rootfs::Source::program),
            Some("posix-thread-probe")
        );
    }
}

#[test]
fn widest_gap_reads_its_lines_only() {
    let lines: Vec<String> = [
        "service gap: 1 kind 26 900 ticks of 4000",
        "service gap: 2 kind 46 11309 ticks of 16043",
        "service gap: 1 kind 26 35104 ticks of 40304",
        "service wait: 2 kind 25 90000 ticks of 170000",
        "service gap: 1 kind x 99999 ticks of 100000",
    ]
    .iter()
    .map(|l| (*l).to_string())
    .collect();
    assert_eq!(
        widest_gap(&lines),
        Some(("1".to_string(), 26, 35104, 40304))
    );
    assert_eq!(widest_gap(&[]), None);
}

#[test]
fn longest_waits_reads_its_lines_only() {
    let lines: Vec<String> = [
        "service step: 2 kind 25 8000 ticks detail 0",
        "service wait: 2 kind 25 9000 ticks of 17000",
        "service wait: 4 kind 64 5000 ticks of 6000",
        "service wait: 2 kind 25 12246 ticks of 18306",
        "service wait: 2 kind 65 100 ticks of 200",
        "service wait: 2 kind x 100 ticks of 200",
        "service wait: 2 kind 7 100 ticks 200",
    ]
    .map(String::from)
    .into();
    // The last line of a kind is its longest; W is the wait and A the step.
    assert_eq!(
        longest_waits(&lines, "2"),
        vec![(25, 12_246, 18_306), (65, 100, 200)]
    );
    assert_eq!(longest_waits(&lines, "4"), vec![(64, 5_000, 6_000)]);
    assert!(longest_waits(&lines, "5").is_empty());
    assert_eq!(wait_of(&longest_waits(&lines, "2"), 25), 12_246);
    assert_eq!(wait_of(&longest_waits(&lines, "2"), 1), 0);
}

// A client waits for the step running and then for its own: both are no
// longer than B; the limit stands 10 % above the sum; a portion has room
// for the noise inside B.
const _: () = assert!((2 * TERM_B + 2_034) * 11 <= CALL_WAIT_MAX * 10);
const _: () = assert!(CALL_WAIT_MAX == 48_000);
const _: () = assert!(PORTION_MAX + 1_200 < TERM_B);

#[test]
fn a_wait_past_the_limit_fails() {
    // A call and the heartbeat have CALL_WAIT_MAX, and a cut line fails.
    // (the tag 10 is a service without a budget)
    let call = |w: u64| vec![format!("service wait: 10 kind 25 {w} ticks of {w}")];
    assert!(check_waits(&call(CALL_WAIT_MAX), &["10"], "t").is_ok());
    assert!(check_waits(&call(CALL_WAIT_MAX + 1), &["10"], "t").is_err());
    let cut = vec!["service wait cut: 2 kind 25 9000 ticks of 8000".to_owned()];
    assert!(check_waits(&cut, &["5"], "t").is_err());
    let lost = vec!["service step cpu lost: 4 kind 14".to_owned()];
    assert!(check_waits(&lost, &["4"], "t").is_err());
    assert!(check_waits(&lost, &["10"], "t").is_err());
    let ok = vec![format!(
        "service wait: 10 kind 25 {CALL_WAIT_MAX} ticks of 600000"
    )];
    assert!(check_waits(&ok, &["10"], "t").is_ok());
    let bad = vec![format!(
        "service wait: 10 kind 25 {} ticks of 600000",
        CALL_WAIT_MAX + 1
    )];
    assert!(check_waits(&bad, &["10"], "t").is_err());
    assert!(check_waits(&bad, &["5"], "t").is_ok());
    // The preemption after init's answer has no limit.
    let preempted = vec!["service preempt: 4 kind 64 900000 ticks of 950000".to_owned()];
    assert!(check_waits(&preempted, &["4"], "t").is_ok());
}

#[test]
fn a_service_with_a_budget_may_wait_for_two_refills_of_the_process_service() {
    // (10 ms - 200 us) / 16 ns = 612,500 ticks for each refill, and the C of the three budgets.
    let taken = if init::table::ramfs::RAM_BUDGET_ON {
        25_000
    } else {
        9_375
    };
    let most = 48_000 + 2 * 612_500 + taken;
    for tag in ["4", "5"] {
        for kind in [10, 21, 28, 63, 64, 65, 66] {
            assert_eq!(call_wait_max(tag, kind), most, "{tag} {kind}");
        }
    }
    let ram = if init::table::ramfs::RAM_BUDGET_ON {
        most
    } else {
        CALL_WAIT_MAX
    };
    assert_eq!(call_wait_max("2", 65), ram);
    assert_eq!(call_wait_max("2", 25), ram);
    // A service without a budget keeps the bound.
    assert_eq!(call_wait_max("10", 65), CALL_WAIT_MAX);
    let line = |w: u64| vec![format!("service wait: 5 kind 65 {w} ticks of 2000000")];
    assert!(check_waits(&line(most), &["5"], "t").is_ok());
    assert!(check_waits(&line(most + 1), &["5"], "t").is_err());
}

#[test]
fn the_waits_of_process_steps_follow_the_budgets_of_its_table() {
    let table = init::table::ramfs::POSIX_STEPS_TABLE;
    // The RAM file service: the refills of the process service and the C of pipe, clock and
    // entropy.
    assert_eq!(steps_wait_max(table, "2", 2), 1_283_937);
    assert_eq!(steps_wait_chosen(table, "2"), 671_437);
    // The pipe service has the C of the RAM file service there.
    assert_eq!(
        steps_wait_chosen(table, "4"),
        48_000 + 612_500 + 15_625 + 2 * 3_125
    );
    // Entropy waits for its own refill alone, however many the process service takes.
    assert_eq!(
        steps_wait_max(table, "11", 2),
        steps_wait_max(table, "11", 0)
    );
    assert!(table.iter().all(|r| r.name != "tty"));
    // init and the entropy device's driver have no budget.
    for tag in ["6", "10"] {
        assert_eq!(steps_wait_max(table, tag, 2), CALL_WAIT_MAX);
    }
    for tag in ["1", "6", "10", "11"] {
        assert_eq!(steps_wait_chosen(table, tag), 100_000);
    }
}

/// The lines of a run for `getlimit_bound`: five services above the
/// client with a step of kind 64 of 10,000 and a wait of 4,000, init with
/// a notice of 8,000 and a heartbeat of 3,000.
fn getlimit_lines(wait: u64) -> Vec<String> {
    let mut lines = vec![format!(
        "posix-procs: getlimit wait max {wait} ticks in 110 asks"
    )];
    for tag in GETLIMIT_ABOVE {
        lines.push(format!("service step: {tag} kind 64 10000 ticks detail 0"));
        lines.push(format!("service wait: {tag} kind 64 4000 ticks of 14000"));
    }
    lines.push("service step: 6 kind 64 8000 ticks detail 0".to_owned());
    lines.push("service step: 6 kind 4 3000 ticks detail 0".to_owned());
    lines
}

/// The GetLimit ask is held against CALL_WAIT_MAX and the steps of the
/// services above the client in the same run: 48,000 + 5 * 14,000 +
/// 8,000 + 5 * 3,000 = 141,000.
#[test]
fn getlimit_is_judged_by_blocking_plus_interference() {
    assert_eq!(
        getlimit_bound(&getlimit_lines(1)),
        Ok((CALL_WAIT_MAX, 5 * 14_000 + 8_000 + 5 * 3_000))
    );
    assert!(check_getlimit_wait(&getlimit_lines(141_000)).is_ok());
    assert!(check_getlimit_wait(&getlimit_lines(141_001)).is_err());
    // A service that printed no step of kind 64 or an init with no
    // heartbeat step: the bound is not made.
    let mut lines = getlimit_lines(1);
    lines.retain(|l| !l.starts_with("service step: 10 "));
    assert!(getlimit_bound(&lines).unwrap_err().contains("tag 10"));
    let mut lines = getlimit_lines(1);
    lines.retain(|l| !l.starts_with("service step: 6 kind 4 "));
    assert!(getlimit_bound(&lines).is_err());
}

fn beats(wait: u64, preempt: u64) -> Vec<String> {
    let mut lines = Vec::new();
    for tag in ["1", "2", "4", "10", "11"] {
        lines.push(format!("service step: {tag} kind 64 3000 ticks detail 0"));
        lines.push(format!(
            "service wait: {tag} kind 64 {wait} ticks of 900000"
        ));
        lines.push(format!(
            "service preempt: {tag} kind 64 {preempt} ticks of 900000"
        ));
        lines.push(format!("service beats: {tag} 128"));
    }
    lines
}

/// The heartbeat of every service has a wait under CALL_WAIT_MAX; the
/// preemption after init's answer is printed and has no limit.
#[test]
fn heartbeats_are_judged_by_the_wait_until_the_answer() {
    assert!(check_heartbeats(&beats(4_000, 800_000)).is_ok());
    // A quiet run has no preemption and still divides: not a failure.
    assert!(check_heartbeats(&beats(4_000, 0)).is_ok());
    // No reply divided in a service: the division is gone.
    let mut undivided = beats(4_000, 100);
    undivided.retain(|l| !l.starts_with("service beats: 4 "));
    assert!(
        check_heartbeats(&undivided)
            .unwrap_err()
            .contains("divided no wait")
    );
    // The whole heartbeat past what the watchdog leaves.
    assert!(
        check_heartbeats(&beats(4_000, WATCH_LEFT_TICKS))
            .unwrap_err()
            .contains("watchdog")
    );
    assert!(check_waits(&beats(4_000, 800_000), &["1", "2", "4", "10", "11"], "t").is_ok());
    // A wait of 60,000 ticks before init's answer (init spins before it
    // replies) fails the run.
    let spinning = beats(60_000, 100);
    assert!(check_heartbeats(&spinning).is_ok());
    assert!(check_waits(&spinning, &["1", "2", "4", "10", "11"], "t").is_err());
    // A service whose heartbeat was not counted fails.
    let mut missing = beats(4_000, 100);
    missing.retain(|l| !l.starts_with("service wait: 10 "));
    assert!(
        check_heartbeats(&missing)
            .unwrap_err()
            .contains("service of tag 10")
    );
    assert_eq!(
        longest_preempts(&beats(1, 77), "2"),
        vec![(64, 77, 900_000)]
    );
    assert_eq!(longest_waits(&beats(1, 77), "2"), vec![(64, 1, 900_000)]);
}

/// The steps of init are measured and none passes B.
#[test]
fn init_steps_are_measured_and_under_b() {
    let steps = |ticks: u64| -> Vec<String> {
        [1, 2, 3, 4]
            .iter()
            .map(|k| format!("service step: 6 kind {k} {ticks} ticks detail 0"))
            .collect()
    };
    assert!(check_init_steps(&steps(TERM_B)).is_ok());
    assert!(check_init_steps(&steps(TERM_B + 1)).is_err());
    let mut few = steps(100);
    few.pop();
    assert!(check_init_steps(&few).unwrap_err().contains("kind 4"));
    assert!(check_init_steps(&[]).is_err());
}

/// The echo of INTR and the kernel's line about SIGINT come in either order.
#[test]
fn the_echo_of_intr_and_the_sigint_line_are_taken_in_either_order() {
    let script = |first: &str, second: &str| {
        let mut cmd = std::process::Command::new("sh");
        cmd.arg("-c").arg(format!(
            "echo 'tty-probe: canonical read waits'; echo '{first}'; echo '{second}'; exec cat"
        ));
        qemu::Run::start(cmd, qemu::Input::Pipe).unwrap()
    };
    let line = "tty: SIGINT, no foreground process group";
    for (first, second) in [("^C", line), (line, "^C")] {
        let mut run = script(first, second);
        run.expect("canonical read waits", Duration::from_secs(5))
            .unwrap();
        expect_interrupt_echo(&mut run).unwrap();
        run.stop();
    }
}

/// The steps of the console driver are measured and none passes 0.9 of B, the busy tick of
/// the log included.
#[test]
fn console_driver_steps_are_measured_and_under_nine_tenths_of_b() {
    let steps = |tick: u64| -> Vec<String> {
        vec![
            "service step: 18 kind 11 8490 ticks detail 0".to_owned(),
            format!("service step: 18 kind 64 {tick} ticks detail 112"),
            "service step: 18 kind 65 1851 ticks detail 0".to_owned(),
        ]
    };
    assert!(check_console_driver_steps(&steps(TERM_B * 9 / 10)).is_ok());
    // The calls on a loan stay under B_K, 9,375 ticks: 8,490 was measured.
    assert_eq!(CONSOLE_LOAN_STEP_MAX, 9_375);
    let mut loan = steps(13_000);
    loan[0] = "service step: 18 kind 11 9375 ticks detail 0".to_owned();
    assert!(check_console_driver_steps(&loan).is_ok());
    loan[0] = "service step: 18 kind 11 9376 ticks detail 0".to_owned();
    assert!(
        check_console_driver_steps(&loan)
            .unwrap_err()
            .contains("on a loan")
    );
    loan[0] = "service step: 18 kind 12 12000 ticks detail 0".to_owned();
    loan.insert(0, "service step: 18 kind 11 8490 ticks detail 0".to_owned());
    assert!(check_console_driver_steps(&loan).is_err());
    // Other kinds are held to 0.9 B only.
    loan[1] = "service step: 18 kind 13 12000 ticks detail 0".to_owned();
    assert!(check_console_driver_steps(&loan).is_ok());
    assert!(
        check_console_driver_steps(&steps(20_410))
            .unwrap_err()
            .contains("detail 112")
    );
    // The tick of 24 records of run 44468779564 (23,092 ticks, detail 124) is over the bound;
    // the tick of 12 records, about 13,000, is 71 % of it.
    let mut two = steps(13_000);
    two[1] = "service step: 18 kind 64 23092 ticks detail 124".to_owned();
    assert!(
        check_console_driver_steps(&two)
            .unwrap_err()
            .contains("23092")
    );
    // The table of the service stands for lines lost in the burst.
    let mut table = steps(13_000);
    table[1] = "service table: 18 kind 64 13000 ticks detail 112 preempts 0".to_owned();
    assert!(check_console_driver_steps(&table).is_ok());
    // Without a step of the calls, or of the log tick, the table was not printed.
    assert!(check_console_driver_steps(&steps(100)[..1]).is_err());
    assert!(check_console_driver_steps(&[]).is_err());
    let calls_only = &steps(100)[..1];
    assert!(
        check_console_driver_steps(calls_only)
            .unwrap_err()
            .contains("log tick")
    );
}

#[test]
fn the_console_dialog_requires_the_mark_of_the_drivers_budget() {
    let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert!(require_driver_budget_mark(&lines(&["uart: serve runs under its budget"])).is_ok());
    assert!(
        require_driver_budget_mark(&lines(&["virtio-console: serve runs under its budget"]))
            .is_ok()
    );
    assert!(
        require_driver_budget_mark(&lines(&["uart: serve has no budget", "tty: ready"]))
            .unwrap_err()
            .contains("unbudgeted")
    );
    assert!(require_driver_budget_mark(&[]).is_err());
}

#[test]
fn full_watch_case_survives_a_longer_single_item_maximum() {
    let mut lines = Vec::new();
    // The pipe service's full Watch has 32 elements, the terminal's 16.
    for (tag, methods, full) in [(4, [14, 15, 16], 32), (5, [25, 26, 27], 16)] {
        for method in methods {
            lines.push(format!(
                "service step: {tag} kind {method} 15000 ticks detail 1"
            ));
            lines.push(format!(
                "service case: {tag} kind {method} 14000 ticks detail {full}"
            ));
        }
        for kind in [64, 65] {
            lines.push(format!(
                "service step: {tag} kind {kind} 1000 ticks detail 0"
            ));
        }
    }
    assert!(super::check_watch_steps(&lines).is_ok());
    let mut missing = lines.clone();
    missing.retain(|line| !line.starts_with("service case: 5 kind 26 "));
    assert!(super::check_watch_steps(&missing).is_err());
    // A Watch of the terminal past B, past 18 000 under B, or with
    // more than 16 elements fails.
    for bad in [
        "service case: 5 kind 26 20539 ticks detail 16",
        "service case: 5 kind 25 18500 ticks detail 16",
        "service step: 5 kind 25 15000 ticks detail 32",
    ] {
        let mut worse = lines.clone();
        worse.push(bad.into());
        assert!(super::check_watch_steps(&worse).is_err(), "{bad}");
    }
}

/// Each step of the pipe and terminal services but the signal of life
/// (kind 64) is held to 0.9 of term B.
#[test]
fn watch_steps_are_held_to_nine_tenths_of_b() {
    let mut lines = Vec::new();
    for (tag, methods, full) in [(4, [14, 15, 16], 32), (5, [25, 26, 27], 16)] {
        for method in methods {
            lines.push(format!(
                "service case: {tag} kind {method} 14000 ticks detail {full}"
            ));
        }
        for kind in [64, 65] {
            lines.push(format!(
                "service step: {tag} kind {kind} 1000 ticks detail 0"
            ));
        }
    }
    assert!(super::check_watch_steps(&lines).is_ok());
    let limit = WATCH_STEP_MAX;
    assert_eq!(limit, TERM_B * 9 / 10);
    for (bad, ok) in [
        // WatchStart of the pipe service is held to nine tenths of B.
        (
            "service step: 4 kind 14 18888 ticks detail 32".to_string(),
            false,
        ),
        (
            format!("service step: 4 kind 14 {limit} ticks detail 32"),
            true,
        ),
        (
            format!("service step: 4 kind 14 {} ticks detail 32", limit + 1),
            false,
        ),
        (
            format!("service case: 4 kind 14 {} ticks detail 32", limit + 1),
            false,
        ),
        // Every other step is held to nine tenths of B.
        (
            "service step: 4 kind 15 18888 ticks detail 32".to_string(),
            false,
        ),
        (
            format!("service step: 4 kind 15 {limit} ticks detail 32"),
            true,
        ),
        (
            "service case: 4 kind 16 18888 ticks detail 32".to_string(),
            false,
        ),
        (
            "service step: 5 kind 14 18888 ticks detail 0".to_string(),
            false,
        ),
        (
            format!("service step: 5 kind 26 {} ticks detail 16", limit + 1),
            false,
        ),
        (
            format!("service step: 4 kind 65 {} ticks detail 0", limit + 1),
            false,
        ),
        (
            format!("service step: 4 kind 64 {} ticks detail 0", limit + 1),
            true,
        ),
    ] {
        let mut probe = lines.clone();
        probe.push(bad.clone());
        assert_eq!(super::check_watch_steps(&probe).is_ok(), ok, "{bad}");
    }
}
use super::*;

/// The check of the layer's names takes every global defined symbol
/// that is no Rust symbol, and lets through only the platform's names.
#[test]
fn layer_names_are_found() {
    let listing = "\n/x/libposix_abi.rlib(posix_abi-1.o):\n\
                       0000000000000000 T strlen\n\
                       0000000000000010 T _RNvCs123_9posix_abi4open\n\
                       0000000000000020 T _ZN9posix_abi4read17h0E\n\
                       0000000000000030 T stafeto_read\n\
                       0000000000000040 T __rt_main\n\
                       0000000000000050 D STAFETO_PLATFORM_ABI\n\
                       0000000000000060 T memset\n\
                                        U strcmp\n";
    let names = c_symbols(listing);
    assert_eq!(
        names,
        [
            "strlen",
            "stafeto_read",
            "__rt_main",
            "STAFETO_PLATFORM_ABI",
            "memset"
        ]
    );
    let refused: Vec<_> = names.iter().filter(|n| !layer_symbol_allowed(n)).collect();
    assert_eq!(refused, ["strlen", "memset"]);
}

/// The libraries of the layer come from cargo's messages.
#[test]
fn layer_libraries_come_from_cargo() {
    let messages = "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"posix_abi\"},\"filenames\":[\"/t/libposix_abi-1.rlib\",\"/t/libposix_abi-1.rmeta\"]}\n\
                        {\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"rt\"},\"filenames\":[\"/t/librt-2.rlib\"]}\n";
    assert_eq!(
        layer_libraries(messages),
        [PathBuf::from("/t/libposix_abi-1.rlib")]
    );
}

/// The layer's data counts the data and bss symbols of its crates.
#[test]
fn layer_data_counts_its_crates() {
    let listing = "0000000000001000 0000000000000800 b posix_sync::TABLE\n\
                       0000000000002000 0000000000000100 d rt::time::SCALE\n\
                       0000000000003000 0000000000000388 b relibc::ALLOCATOR\n\
                       0000000000004000 0000000000000040 t posix_abi::read\n\
                       0000000000005000 0000000000000010 D posix_abi::relibc::TABLE\n";
    assert_eq!(layer_data_of(listing), 0x800 + 0x100 + 0x10);
}

#[test]
fn kill_itself_is_what_an_assembler_makes() {
    // movz x0, #0x1; movk x0, #0x1, lsl #16; svc #13; ldr x0, [x0]
    assert_eq!(
        KILL_ITSELF,
        [0xD280_0020, 0xF2A0_0020, 0xD400_01A1, 0xF940_0000]
    );
}

#[test]
fn variants_have_their_own_artifacts_and_features() {
    let all = Variant::ALL;
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a.stem(), b.stem());
            assert_ne!(a.feature(), b.feature());
        }
    }
    assert_eq!(Variant::Normal.feature(), None);
}

/// Every kind of test build has a second image with the EL0 tests alone,
/// and no other build has one.
#[test]
fn each_kind_of_test_build_has_an_el0_image() {
    for (whole, half) in [
        (Variant::Test, Variant::TestEl0),
        (Variant::Baseline, Variant::BaselineEl0),
        (Variant::Trace, Variant::TraceEl0),
        (Variant::TestIcount, Variant::TestIcountEl0),
        (Variant::TestIcountStamps, Variant::TestIcountStampsEl0),
        (Variant::TestDetail, Variant::TestDetailEl0),
        (Variant::TestIcountStampsPc, Variant::TestIcountStampsPcEl0),
        (Variant::TestStampsPc, Variant::TestStampsPcEl0),
    ] {
        assert_eq!(whole.el0_half(), Some(half));
        assert_eq!(
            half.feature(),
            Some(format!("{},el0-half", whole.feature().unwrap()).as_str())
        );
        assert_eq!(half.el0_half(), None);
    }
    for other in [Variant::Normal, Variant::TraceNormal, Variant::FaultProbe] {
        assert_eq!(other.el0_half(), None);
    }
}

/// The text of every file under `dirs` of the workspace that reads as
/// UTF-8, with its path from the workspace's root.
fn texts(dirs: &[&str]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut paths: Vec<_> = dirs.iter().map(|dir| root().join(dir)).collect();
    while let Some(path) = paths.pop() {
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).expect("a readable directory");
            paths.extend(entries.map(|e| e.expect("a directory entry").path()));
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let name = path.strip_prefix(root()).expect("a path in the workspace");
        found.push((name.to_string_lossy().into_owned(), text));
    }
    found
}

/// The kernel keeps the FP and SIMD registers for programs and saves
/// them only when threads switch (spec 8), so FP or SIMD anywhere else
/// in the kernel would change a program's registers without a word.
/// Only the thread switch and the EL0 test programs may assemble them.
/// Every crate linked into the kernel is searched: the kernel itself,
/// karch, kboot, kcore, abi and bootimg.
#[test]
fn only_the_thread_switch_uses_fp() {
    let mut found: Vec<_> = texts(&[
        "kernel",
        "karch",
        "kboot",
        "kcore",
        "lib/abi",
        "lib/bootimg",
    ])
    .into_iter()
    .filter(|(_, text)| {
        text.lines().any(|l| {
            (l.contains(".arch_extension") && (l.contains("fp") || l.contains("simd")))
                || ((l.contains("target_feature") || l.contains("target-feature"))
                    && (l.contains("neon") || l.contains("fp-armv8")))
        })
    })
    .map(|(name, _)| name)
    .collect();
    found.sort();
    assert_eq!(found, ["karch/src/fpsimd.S", "kernel/src/ktest/el0.S"]);
}

/// The kernel variants with features build in `target/kernel-variants`: cargo locks a target
/// directory for a whole build, and in the directory of the programs the builds of variants
/// made every build of programs wait. The normal kernel stays in `target`.
#[test]
fn kernel_variants_build_in_a_directory_of_their_own() {
    assert_eq!(
        kernel_variants_dir(),
        target_dir().join("kernel-variants"),
        "the directory of the kernel variants"
    );
    assert_ne!(kernel_variants_dir(), target_dir());
    let source = include_str!("main.rs");
    assert!(
        source.contains("(variant_build_dir(variant), &VARIANT_LOCK)"),
        "build_kernel picks the directory and the lock of the variants"
    );
    // The kernels that the group `build` makes side by side lock no directory of another.
    let built = built_kernels();
    let featured = built.iter().filter(|v| v.feature().is_some());
    let dirs: std::collections::BTreeSet<PathBuf> =
        featured.clone().map(|v| variant_build_dir(*v)).collect();
    assert_eq!(dirs.len(), featured.count());
    assert!(!dirs.contains(&kernel_variants_dir()) && !dirs.contains(&target_dir()));
}
/// Cargo writes under CARGO_TARGET_DIR when it is set, which cargo
/// takes from the directory it runs in, the workspace's root for
/// xtask's builds, and under target/ of the workspace otherwise; the
/// kernel's ELF and the programs are taken from there.
#[test]
fn artifacts_come_from_cargo_target_dir() {
    let root = Path::new("/w");
    assert_eq!(target_dir_of(None, root), Path::new("/w/target"));
    assert_eq!(target_dir_of(Some("/t".into()), root), Path::new("/t"));
    assert_eq!(target_dir_of(Some("out".into()), root), Path::new("/w/out"));
    assert_eq!(
        cargo_output(
            &target_dir_of(Some("/t".into()), root),
            KERNEL_TARGET,
            Profile::Release,
            "kernel"
        ),
        Path::new("/t/aarch64-unknown-none-softfloat/release/kernel")
    );
}

/// The lines of the section `[profile.NAME]` of the workspace's
/// Cargo.toml, up to the next section.
fn profile_section(name: &str) -> Vec<String> {
    let toml = std::fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    let head = format!("[profile.{name}]");
    toml.lines()
        .skip_while(|l| *l != head)
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .map(str::to_string)
        .collect()
}

/// Spec 5.4, 15.2: the programs of the test images build with the
/// profile `checked`, release with debug assertions, where rt is
/// strict; cargo writes them under checked/.
#[test]
fn test_images_build_with_the_checked_profile() {
    assert_eq!(TEST_PROFILE.args(), ["--profile", "checked"]);
    assert_eq!(
        cargo_output(Path::new("/t"), PROGRAM_TARGET, TEST_PROFILE, "test-init"),
        Path::new("/t/aarch64-unknown-none/checked/test-init")
    );
    let checked = profile_section("checked");
    for line in ["inherits = \"release\"", "debug-assertions = true"] {
        assert!(
            checked.iter().any(|l| l == line),
            "[profile.checked] has no line {line}"
        );
    }
}

/// The profile `light`: release with thin link-time optimization and with more code generation
/// units. Only the runs of the deliberate breaks whose verdict is a line of the probe take it
/// (a count of ticks, a size or the image that ships never does), and these files name it
/// (main.rs for the poll probe, ci.rs for the build ahead of the probes).
#[test]
fn light_profile_is_for_the_breaks_that_name_it() {
    assert_eq!(Profile::Light.args(), ["--profile", "light"]);
    assert_eq!(
        cargo_output(Path::new("/t"), PROGRAM_TARGET, Profile::Light, "probe"),
        Path::new("/t/aarch64-unknown-none/light/probe")
    );
    let light = profile_section("light");
    for line in [
        "inherits = \"release\"",
        "lto = \"thin\"",
        "codegen-units = 16",
    ] {
        assert!(
            light.iter().any(|l| l == line),
            "[profile.light] has no line {line}"
        );
    }
    let mut users: Vec<_> = texts(&["xtask/src"])
        .into_iter()
        .filter(|(name, text)| {
            !name.ends_with("main.rs")
                && name != "xtask/src/tests.rs"
                && text.contains("Profile::Light")
        })
        .map(|(name, _)| name)
        .collect();
    users.sort();
    assert_eq!(
        users,
        [
            "xtask/src/ci.rs",
            "xtask/src/layer_posix.rs",
            "xtask/src/posix_fdx.rs",
            "xtask/src/wl_pair.rs"
        ]
    );
}

/// Spec 5.4: the boot image that ships builds with `--release`, whose
/// profile keeps debug assertions off; that its programs carry no
/// panic on BAD_HANDLE, the step strict_panic_only_in_checked_programs
/// checks on the ELF files.
#[test]
fn normal_image_builds_without_checks() {
    assert_eq!(BOOT_PROFILE.args(), ["--release"]);
    assert!(
        !profile_section("release")
            .iter()
            .any(|l| l.starts_with("debug-assertions")),
        "[profile.release] sets debug-assertions"
    );
}

/// The private copies of the ELF files of an image sit in a directory beside the private
/// image, under the names of the programs.
#[test]
fn private_elf_is_beside_the_private_image() {
    assert_eq!(
        private_elf(Path::new("/t/private-images/boot-x-1-2.img"), "probe"),
        Path::new("/t/private-images/boot-x-1-2/probe")
    );
}

/// `u128_division` finds the symbols of a 128-bit division in the
/// lines `llvm-nm -C --defined-only` prints, and nothing in others.
#[test]
fn u128_division_is_found_by_its_symbols() {
    let nm = "ffffffffc001d3b8 t __udivti3\n0000000000201000 T _start\n";
    assert_eq!(u128_division(nm), ["__udivti3"]);
    assert!(u128_division("0000000000201000 T __umodti3_like\n").is_empty());
    let both = "1 T __umodti3\n2 t __udivti3\n";
    assert_eq!(u128_division(both), ["__udivti3", "__umodti3"]);
    let signed = "1 T __modti3\n2 t __divti3\n";
    assert_eq!(u128_division(signed), ["__divti3", "__modti3"]);
}

/// `once` calls `make` at most once for a key: a second call with the
/// same key returns the cached value with no further call, a call with
/// another key builds its own, and a `make` that fails is not cached.
#[test]
fn once_builds_a_key_only_once() {
    let made: Mutex<Vec<(&str, u32)>> = Mutex::new(Vec::new());
    let calls = Mutex::new(0u32);
    let make = |calls: &Mutex<u32>| {
        *calls.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        Ok(*calls.lock().unwrap_or_else(PoisonError::into_inner))
    };
    assert_eq!(once(&made, "a", || make(&calls)), Ok(1));
    assert_eq!(once(&made, "a", || make(&calls)), Ok(1));
    assert_eq!(*calls.lock().unwrap_or_else(PoisonError::into_inner), 1);
    assert_eq!(once(&made, "b", || make(&calls)), Ok(2));
    assert_eq!(*calls.lock().unwrap_or_else(PoisonError::into_inner), 2);

    let failing: Mutex<Vec<(&str, u32)>> = Mutex::new(Vec::new());
    assert_eq!(
        once(&failing, "x", || Err::<u32, _>("no".into())),
        Err("no".into())
    );
    assert_eq!(once(&failing, "x", || Ok(1)), Ok(1));
}

/// The boot report passes with each of its lines whole, and fails
/// without any one of them or with one that tells of another machine;
/// the RAM and the PSCI conduit come from the machine.
#[test]
fn boot_smoke_needs_every_report_line() {
    assert_eq!(
        (qemu::VIRT.ram(), qemu::VIRT_2G.ram()),
        (512 << 20, 2 << 30)
    );
    assert_eq!(
        (qemu::VIRT.psci(), qemu::VIRT_EL2_V3.psci()),
        ("Hvc", "Smc")
    );
    let report = [
        "stafeto 0.1.0 booting",
        "memory     0x40000000..0x60000000",
        "boot image 0x48000000..0x48005000",
        GIC_V2_LINE,
        "psci       Hvc",
        "timer      62500000 Hz",
        "boot complete",
    ]
    .map(String::from);
    let check = |lines: &[String], m, gic| boot_report(lines, m, 0x5000, gic);
    assert_eq!(check(&report, &qemu::VIRT, GIC_V2_LINE), Ok(62_500_000));
    for i in 0..report.len() {
        let mut cut = report.to_vec();
        cut.remove(i);
        let cut = check(&cut, &qemu::VIRT, GIC_V2_LINE);
        assert!(cut.is_err(), "without {:?}", report[i]);
    }
    assert!(check(&report, &qemu::VIRT, GIC_V3_LINE).is_err());
    assert!(check(&report, &qemu::VIRT_2G, GIC_V2_LINE).is_err());
    assert!(check(&report, &qemu::VIRT_EL2, GIC_V2_LINE).is_err());
    for (i, other) in [
        (2, "boot image 0x48000000..0x48006000"),
        (5, "timer      0 Hz"),
    ] {
        let mut changed = report.clone();
        changed[i] = other.to_string();
        let changed = check(&changed, &qemu::VIRT, GIC_V2_LINE);
        assert!(changed.is_err(), "with {other:?}");
    }
    let mut el2 = report.clone();
    el2[4] = "psci       Smc".to_string();
    el2[5] = "timer      24000000 Hz".to_string();
    assert_eq!(check(&el2, &qemu::VIRT_EL2, GIC_V2_LINE), Ok(24_000_000));
    // The early line after the report's memory, or twice, is out of its
    // order.
    let mut late = report.to_vec();
    late.swap(0, 1);
    assert!(check(&late, &qemu::VIRT, GIC_V2_LINE).is_err());
    let mut twice = report.to_vec();
    twice.push("stafeto 0.2.0 booting".into());
    assert!(check(&twice, &qemu::VIRT, GIC_V2_LINE).is_err());
}

/// The SMP boot wants every CPU's line, with EL1 and a timer that
/// fired, its Aff0 as its number, and the SGI probe after them.
#[test]
fn smp_report_needs_every_cpu_and_the_probe() {
    let mut good: Vec<String> = (0..4)
        .map(|n| format!("cpu {n}      MPIDR {:#x} EL1 timer ok", 0x8000_0000u64 + n))
        .collect();
    good.push("sgi        4 CPUs, all 12 pairs: ping and pong ok".into());
    good.push("obj        4 CPUs, 8000 sections: exclusion ok, longest wait 312 ticks".into());
    good.push("qsbr       4 CPUs: a period ended after 912 ticks".into());
    assert_eq!(smp_report(&good, 4), Ok(()));
    let mut cut = good.clone();
    cut.remove(2);
    assert!(smp_report(&cut, 4).unwrap_err().contains("CPU 2"));
    let mut el2 = good.clone();
    el2[1] = "cpu 1      MPIDR 0x80000001 EL2 timer ok".into();
    assert!(smp_report(&el2, 4).unwrap_err().contains("EL1"));
    let mut late = good.clone();
    late[3] = "cpu 3      MPIDR 0x80000003 EL1 timer late".into();
    assert!(smp_report(&late, 4).is_err());
    let mut wrong = good.clone();
    wrong[2] = "cpu 2      MPIDR 0x80000003 EL1 timer ok".into();
    assert!(smp_report(&wrong, 4).unwrap_err().contains("0x80000003"));
    let mut no_probe = good.clone();
    no_probe.remove(4);
    assert!(smp_report(&no_probe, 4).unwrap_err().contains("sgi"));
    let mut no_period = good.clone();
    no_period.pop();
    assert!(smp_report(&no_period, 4).unwrap_err().contains("qsbr"));
    let mut no_lock = good.clone();
    no_lock.remove(5);
    assert!(smp_report(&no_lock, 4).unwrap_err().contains("obj"));
    for (n, whole) in [(3, false), (4, true), (977, true), (8001, false)] {
        let mut few = good.clone();
        few[5] = format!("obj        4 CPUs, {n} sections: exclusion ok, longest wait 312 ticks");
        assert_eq!(smp_report(&few, 4).is_ok(), whole, "{n} sections");
    }
    let mut early = good.clone();
    early.rotate_right(1);
    assert!(smp_report(&early, 4).unwrap_err().contains("before"));
}

/// `run --store` attaches the disk file of its image, named for the
/// image without its `.img`.
#[test]
fn the_disk_file_of_run_is_named_for_the_image() {
    let file = store_path(Path::new("/x/boot-blk-probe.img"));
    assert_eq!(file.file_name().unwrap(), "store-boot-blk-probe.img");
    assert_eq!(file.parent().unwrap(), target_dir());
    assert_eq!(STORE_BYTES, 536_870_912);
}

/// `cargo xtask run` boots VIRT; with `--hvf` it boots HVF_V3 only
/// where HVF runs and names the reason otherwise; other arguments are
/// refused.
#[test]
fn run_takes_hvf_only_where_it_runs() {
    let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let here = || Ok(());
    let elsewhere = || Err("this is linux on x86_64".to_string());
    let name = |m: Result<&qemu::Machine, String>| m.map(|m| m.name);
    assert_eq!(name(run_machine(&args(&[]), here)), Ok(qemu::VIRT.name));
    assert_eq!(
        name(run_machine(&args(&[]), elsewhere)),
        Ok(qemu::VIRT.name)
    );
    assert_eq!(
        name(run_machine(&args(&["--hvf"]), here)),
        Ok(qemu::HVF_V3.name)
    );
    let why = run_machine(&args(&["--hvf"]), elsewhere).map(drop);
    assert!(why.is_err_and(|e| e.contains("this is linux on x86_64")));
    for other in [&["--hfv"][..], &["--hvf", "--hvf"], &["-nographic"]] {
        assert!(run_machine(&args(other), here).is_err(), "{other:?}");
    }
}

/// The lines of a `crash uart` as a run of the normal build shows them:
/// a record the dead instance did not show before the fault line.
fn crash_run(decision: &str) -> Vec<String> {
    [
        "stafeto> crash uart",
        CRASHING,
        "init: services started",
        "process fault: data abort from EL0 (EC 0x24) ESR=0x92000006 FAR=0x0 ELR=0x202a34",
        &format!("init: uart ended: fault ESR=0x92000006 FAR=0x0 ELR=0x202a34; {decision}"),
        UART_LINE,
        RECONNECTED,
    ]
    .map(String::from)
    .to_vec()
}

/// A driver that died with text in its ring (the console dialog's crash
/// right after a burst, before `settled`): its notice is cut and glued to
/// the kernel's line of the fault, and the shell's line of the crash never
/// came out. The judging names the missing line and does not pass it.
#[test]
fn a_crash_with_text_in_the_ring_is_not_passed() {
    let run: Vec<String> = [
            "stafeto> ",
            "uart: log backlog peak 40 recoprocess fault: data abort from EL0 (EC 0x24) ESR=0x92000006 FAR=0x0 ELR=0x204630",
            "init: uart ended: fault ESR=0x92000006 FAR=0x0 ELR=0x204630; restarts in 100 ms",
            UART_LINE,
            RECONNECTED,
        ]
        .map(String::from)
        .to_vec();
    let e = crash_lines(&run, "restarts in 100 ms").unwrap_err();
    assert!(e.contains("0 lines of the shell's crashing"), "{e}");
}

/// Spec 13.6, 16.2: a `crash uart` passes with the kernel's line of the
/// fault and init's line with its decision, each once, and the lines
/// in their order; it fails with either line missing or twice, with
/// another decision or reason, or out of order.
#[test]
fn a_crash_shows_the_fault_and_the_restart_once() {
    let run = crash_run("restarts in 200 ms");
    assert_eq!(crash_lines(&run, "restarts in 200 ms"), Ok(()));
    assert!(crash_lines(&run, "restarts in 100 ms").is_err());
    for i in 1..run.len() {
        let mut cut = run.clone();
        cut.remove(i);
        if i != 2 {
            assert!(
                crash_lines(&cut, "restarts in 200 ms").is_err(),
                "without {i}"
            );
        }
        let mut twice = run.clone();
        twice.insert(i, run[i].clone());
        if i != 2 && i != run.len() - 1 {
            assert!(
                crash_lines(&twice, "restarts in 200 ms").is_err(),
                "{i} twice"
            );
        }
    }
    let mut swapped = run.clone();
    swapped.swap(3, 4);
    assert!(crash_lines(&swapped, "restarts in 200 ms").is_err());
    let mut late = run.clone();
    late.swap(5, 6);
    assert!(crash_lines(&late, "restarts in 200 ms").is_err());
    let mut exited = run.clone();
    exited[4] = "init: uart ended: exit code 5; restarts in 200 ms".into();
    assert!(crash_lines(&exited, "restarts in 200 ms").is_err());
    let mut elsewhere = run.clone();
    elsewhere[3] = elsewhere[3].replace("FAR=0x0", "FAR=0x8");
    assert!(crash_lines(&elsewhere, "restarts in 200 ms").is_err());
}

/// Spec 13.4, 16.3: the fifth crash passes with the shell's lines, then
/// the fault and init's line with the mark of a broken service, each
/// once and in this order; it fails with either of the last missing or
/// before BROKEN, or with a new driver after it.
#[test]
fn a_broken_driver_shows_its_end_after_the_shell() {
    let end = format!(
        "init: uart ended: fault ESR=0x92000006 FAR=0x0 ELR=0x202a34; {}",
        CRASH_DECISIONS[4]
    );
    let run: Vec<String> = [
        "stafeto> crash uart",
        CRASHING,
        BROKEN,
        "process fault: data abort from EL0 (EC 0x24) ESR=0x92000006 FAR=0x0 ELR=0x202a34",
        &end,
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(broken_lines(&run), Ok(()));
    for i in 1..run.len() {
        let mut cut = run.clone();
        cut.remove(i);
        assert!(broken_lines(&cut).is_err(), "without {i}");
    }
    let mut early = run.clone();
    early.swap(2, 3);
    assert!(broken_lines(&early).is_err());
    let mut restarted = run.clone();
    restarted.push(UART_LINE.into());
    assert!(broken_lines(&restarted).is_err());
}

/// The drivers reach registers through arch::mmio and rt::mmio only
/// (spec 9): one `ldr` or `str` with the address in a register, which a
/// hypervisor emulates from the syndrome [G34]. `read_volatile` and
/// `write_volatile` may compile to a pair or a writeback, which stops
/// QEMU under HVF. Every file of the services and the programs is
/// checked, a new driver with them; the kernel's drivers and those of
/// the tests are listed.
#[test]
fn device_registers_go_through_mmio() {
    let listed = [
        "karch/src/gic.rs",
        "kernel/src/console.rs",
        "tests/init/src/devices.rs",
        "tests/svc/src/device.rs",
    ];
    let mut files: Vec<PathBuf> = listed.iter().map(|f| root().join(f)).collect();
    for dir in ["services", "apps"] {
        rust_files(&root().join(dir), &mut files);
    }
    assert!(
        files
            .iter()
            .any(|f| f.ends_with("services/uart/src/irq.rs")),
        "the walk missed the UART driver"
    );
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a device file");
        assert!(
            !text.contains("read_volatile") && !text.contains("write_volatile"),
            "{} reaches a register without mmio",
            file.display()
        );
    }
}

/// The `.rs` files under `dir`, at any depth, into `files`; none for a
/// directory that is not there.
fn rust_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, files);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn probe_scratch_names_use_the_job_sequence() {
    let src = root().join("xtask/src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(!files.is_empty());
    let mut found = Vec::new();
    for path in files {
        let name = path.strip_prefix(&src).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut test_only = false;
        let mut previous = "";
        let mut function = "";
        for (index, line) in text.lines().enumerate() {
            // Tagged host fixtures in top-level test modules have their own names.
            if previous == "#[cfg(test)]" && line.contains("mod ") && line.ends_with('{') {
                test_only = true;
            } else if line == "}" {
                test_only = false;
                function = "";
            }
            previous = line;
            if let Some((_, rest)) = line.split_once("fn ") {
                function = rest.split('(').next().unwrap();
            }
            // `tests.rs` is the module of host tests of `main.rs`, whole.
            if !test_only
                && name.to_str() != Some("tests.rs")
                && line
                    .split_whitespace()
                    .collect::<String>()
                    .contains(concat!("process::", "id("))
                && !matches!(
                    (name.to_str().unwrap(), function),
                    ("main.rs", "unique_id")
                        | ("keys.rs", "temp_beside")
                        | ("otel_live.rs", "run_name")
                )
            {
                found.push(format!("{}:{} {function}", name.display(), index + 1));
            }
        }
    }
    assert!(found.is_empty(), "use crate::unique_id(): {found:?}");
}

/// Each access of the files that reach device registers with assembly is one
/// `ldr` or `str` (or a byte or a half of it; the programs read with `ldar`,
/// stafeto#1627) with the address in a register, with no writeback and no
/// pair, or the `dmb oshst` of `wmb` [G34]: a hypervisor emulates only such
/// an access from the syndrome. A `nop` follows each access, so that no
/// multiply of a caller comes right after it (the Cortex-A53 erratum 835769).
#[test]
fn mmio_is_one_plain_load_or_store() {
    let kernel = [
        "ldr {v:w}, [{a}]",
        "str {v:w}, [{a}]",
        "ldrb {v:w}, [{a}]",
        "strb {v:w}, [{a}]",
        "ldr {v}, [{a}]",
        "str {v}, [{a}]",
    ];
    let programs = [
        "ldar {v:w}, [{a}]",
        "str {v:w}, [{a}]",
        "ldarb {v:w}, [{a}]",
        "strb {v:w}, [{a}]",
        "ldarh {v:w}, [{a}]",
        "strh {v:w}, [{a}]",
        "ldar {v}, [{a}]",
        "str {v}, [{a}]",
    ];
    for (file, allowed) in [
        ("karch/src/mmio.rs", &kernel[..]),
        ("lib/rt/src/mmio.rs", &programs[..]),
        ("lib/ena/src/mmio.rs", &programs[..]),
        ("lib/nvme/src/mmio.rs", &programs[..]),
        ("lib/virtio-net/src/mmio.rs", &programs[..]),
    ] {
        let text = std::fs::read_to_string(root().join(file)).expect("an mmio file");
        let mut accesses = 0;
        for templates in asm_templates(&text) {
            match templates[..] {
                ["dmb oshst"] => {}
                [access, "nop"] if allowed.contains(&access) => accesses += 1,
                _ => panic!("{file}: asm!({templates:?})"),
            }
        }
        assert!(accesses > 0, "{file} has no access");
    }
}

/// The templates of each `asm!` of `text`: the string literals it starts with,
/// on one line or on several.
fn asm_templates(text: &str) -> Vec<Vec<&str>> {
    text.split("asm!(")
        .skip(1)
        .map(|mut rest| {
            let mut templates = Vec::new();
            while let Some((template, after)) = rest
                .trim_start()
                .strip_prefix('"')
                .and_then(|quoted| quoted.split_once('"'))
            {
                templates.push(template);
                rest = after.strip_prefix(',').unwrap_or("");
            }
            templates
        })
        .collect()
}

/// The LPI's line shares the prefix of the line's path and is passed
/// over; the ITS line passes below its bound and fails above it.
#[test]
fn the_lpi_and_its_lines_are_read_apart() {
    let lines = [
        "interrupt path ticks: lpi=900",
        "interrupt path ticks: driver=1 bind=2 ack=3 portion=4",
        "its command ticks: max=1200 long=0 commands=9",
    ]
    .map(String::from);
    let ticks = ticks_of(&lines, "interrupt path", &INTERRUPT_PATH_ROWS);
    assert_eq!(ticks, Ok(vec![1, 2, 3, 4]));
    assert_eq!(check_its_segment("m", &lines), Ok(()));
    assert_eq!(check_its_segment("m", &lines[..2]), Ok(()));
    let long = [format!(
        "its command ticks: max={} long=5 commands=9",
        ITS_SEGMENT_MAX + 1
    )];
    assert!(check_its_segment("m", &long).is_err());
}

/// The round trip's line gives its six rows in order, and nothing else
/// passes for it.
#[test]
fn round_trip_line_gives_six_rows() {
    let what = "ipc round trip";
    let line = "ipc round trip ticks: null=1 switch=2 fast=3 slow=4 buffer=5 handles=6";
    let lines = ["TEST fast_path_is_taken ok", line].map(String::from);
    let ticks = ticks_of(&lines, what, &ROUND_TRIP_ROWS);
    assert_eq!(ticks, Ok(vec![1, 2, 3, 4, 5, 6]));
    for bad in [
        "ipc round trip ticks: null=1 switch=2 fast=3 slow=4 buffer=5",
        "ipc round trip ticks: null=1 switch=2 fast=3 slow=4 handles=5 buffer=6",
        "ipc round trip ticks: null=x switch=2 fast=3 slow=4 buffer=5 handles=6",
        "ipc round trip ticks: null=1 switch=2 fast=3 slow=4 buffer=5 handles=6 more=7",
    ] {
        let lines = [bad.to_string()];
        assert!(ticks_of(&lines, what, &ROUND_TRIP_ROWS).is_err(), "{bad}");
    }
    assert!(ticks_of(&[], what, &ROUND_TRIP_ROWS).is_err());
}

/// The line of the portions of memory objects gives its eighteen rows in
/// order, and the round trip's does not pass for it.
#[test]
fn memory_portions_line_gives_eighteen_rows() {
    let what = "memory portions";
    let line = "memory portions ticks: create=1 create_high=2 map=3 map_exec=4 unmap=5 protect=6 \
                    protect_exec=7 release=8 first_map=9 dma_create=10 dma_release=11 lazy_touch=12 \
                    lazy_commit=13 lazy_present=14 lazy_release=15 lazy_touch_full=16 lazy_touch_worst=17 lazy_commit_worst=18";
    let lines = [line.to_string()];
    let ticks = ticks_of(&lines, what, &MEMORY_PORTION_ROWS);
    assert_eq!(ticks, Ok((1..=18).collect()));
    for bad in [
        "memory portions ticks: create=1 map=2 map_exec=3 unmap=4 protect=5 protect_exec=6 release=7",
        "memory portions ticks: map=2 create=1 map_exec=3 unmap=4 protect=5 protect_exec=6 release=7 first_map=8",
        "ipc round trip ticks: null=1 switch=2 fast=3 slow=4 buffer=5 handles=6",
    ] {
        let lines = [bad.to_string()];
        assert!(
            ticks_of(&lines, what, &MEMORY_PORTION_ROWS).is_err(),
            "{bad}"
        );
    }
}

/// The guards of the paths of epoch 2 name the row and the excess.
#[test]
fn a_path_past_its_guard_fails_with_the_row_named() {
    let null = |n| {
        guard_margin(
            "normal build",
            &NORMAL_BUILD_ROWS,
            &[n, 1, 1, 1, 1],
            "null",
            NULL_MAX,
        )
    };
    assert_eq!(null(NULL_MAX), Ok(0));
    assert_eq!(null(NULL_MAX - 4), Ok(4));
    let error = null(NULL_MAX + 1).unwrap_err();
    assert!(
        error.contains(&format!("null={}", NULL_MAX + 1)) && error.contains("1 past"),
        "{error}"
    );
    let mut teardown = [0; 12];
    teardown[TEARDOWN_ROWS
        .iter()
        .position(|r| *r == "threads_ready")
        .unwrap()] = THREADS_MAX + 8;
    let error = guard_margin(
        "teardown portions",
        &TEARDOWN_ROWS,
        &teardown,
        "threads_ready",
        THREADS_MAX,
    )
    .unwrap_err();
    assert!(
        error.contains(&format!("threads_ready={}", THREADS_MAX + 8)),
        "{error}"
    );
    assert!(guard_margin("x", &NORMAL_BUILD_ROWS, &[0; 5], "none", 1).is_err());
}

/// A guard with more room than its slack asks to be lowered; at the slack
/// it stays quiet.
#[test]
fn a_guard_with_much_room_asks_to_be_lowered() {
    assert_eq!(
        guard_lower_hint("NULL_MAX", 4, NULL_SLACK, NULL_MAX, NULL_KEEP),
        None
    );
    assert_eq!(
        guard_lower_hint("NULL_MAX", NULL_SLACK, NULL_SLACK, NULL_MAX, NULL_KEEP),
        None
    );
    assert_eq!(
        guard_lower_hint("NULL_MAX", 17, NULL_SLACK, NULL_MAX, NULL_KEEP),
        Some(format!("lower NULL_MAX to {}", NULL_MAX - 13))
    );
    // S5 keeps 10 % above its measure: a measure 301 under the number
    // (room 301) asks for the measure plus 279, which leaves room 279.
    assert_eq!(
        guard_lower_hint(
            "S5_ICOUNT_MAX",
            301,
            S5_ICOUNT_SLACK,
            S5_ICOUNT_MAX,
            S5_ICOUNT_KEEP
        ),
        Some("lower S5_ICOUNT_MAX to 3041".to_owned())
    );
    assert_eq!(
        guard_lower_hint(
            "S5_ICOUNT_MAX",
            300,
            S5_ICOUNT_SLACK,
            S5_ICOUNT_MAX,
            S5_ICOUNT_KEEP
        ),
        None
    );
}

/// B is the longest row of any line of portions or short calls, never
/// the count of threads and never a row of the round trip, which spans
/// two calls.
#[test]
fn a_suspension_number_past_the_kernel_bound_fails_the_parse_of_the_log() {
    let log = |n: u64| {
        vec![format!(
            "suspension scopes ticks: control_stop_no_queue=33 control_stop_cancel=99 \
                 pick_park_selected=80 control_continue=94 resume_portion=3731 longest_portion={n}"
        )]
    };
    let margin = |n| {
        let ticks = ticks_of(&log(n), "suspension scopes", &SUSPENSION_ROWS)?;
        b_margin(
            "t",
            &[("suspension scopes", &SUSPENSION_ROWS[..], ticks)],
            &["obj takes ticks: 1=100".to_owned()],
        )
    };
    assert_eq!(margin(KERNEL_B_MAX), Ok((0, TERM_B - KERNEL_B_MAX)));
    assert!(
        margin(KERNEL_B_MAX + 1)
            .unwrap_err()
            .contains("past KERNEL_B_MAX")
    );
}

/// Each take of OBJ in a stretch counts (N-1) holds: a short stretch
/// with two takes may pass B4_MAX where B with one does not, and a log
/// with no line of takes fails.
#[test]
fn b_4_counts_every_take_of_obj_in_a_stretch() {
    let rows = |n: u64| {
        let log = vec![format!(
            "suspension scopes ticks: control_stop_no_queue=33 control_stop_cancel=99 \
                 pick_park_selected=80 control_continue=94 resume_portion=3731 longest_portion={n}"
        )];
        ticks_of(&log, "suspension scopes", &SUSPENSION_ROWS).unwrap()
    };
    let margin = |takes: &[&str]| {
        let lines: Vec<String> = takes.iter().map(|l| (*l).to_owned()).collect();
        b_margin(
            "t",
            &[("suspension scopes", &SUSPENSION_ROWS[..], rows(10_000))],
            &lines,
        )
    };
    let fits = B4_MAX - 2 * 3 * OBJ_HOLD_MAX;
    assert!(margin(&[&format!("obj takes ticks: 2={fits}")]).is_ok());
    let over = margin(&[
        "obj takes ticks: 0=5",
        &format!("obj takes ticks: 2={}", fits + 1),
    ]);
    if B4_TAKES_ENFORCED {
        assert!(over.unwrap_err().contains("2 * 3 * OBJ_HOLD_MAX"));
    } else {
        assert!(over.is_ok());
    }
    assert!(margin(&[]).unwrap_err().contains("no obj takes"));
    assert_eq!(b_n(4, 7, &[(0, 9), (3, 1)]), (1 + 9 * OBJ_HOLD_MAX, 3, 1));
}

/// A stretch of any section (a call, the cleanup, the code of a test) that
/// takes OBJ twice, or a section of the cleanup (kinds 41 to 54) that
/// holds it past CLEANUP_HOLD_MAX, fails and names the kind; the hold of
/// a call is OBJ_HOLD_MAX's business.
#[test]
fn a_stretch_takes_obj_once_and_a_portion_of_cleanup_holds_it_briefly() {
    let check = |lines: &[&str]| {
        let lines: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
        check_cleanup_sections("t", &lines)
    };
    assert!(
        check(&[
            "obj takes of kind: 53 k=1 ticks=12138",
            "obj takes of kind: 9 k=1 ticks=7936",
            "obj hold kind ticks: 53=3800",
            "obj hold kind ticks: 9=3900",
        ])
        .is_ok()
    );
    let err = check(&["obj takes of kind: 53 k=2 ticks=6232"]).unwrap_err();
    assert!(
        err.contains("teardown stage") && err.contains("kind 53"),
        "{err}"
    );
    let err = check(&["obj takes of kind: 10 k=2 ticks=3106"]).unwrap_err();
    assert!(
        err.contains("MemUnmap") && err.contains("kind 10") && err.contains("2 times"),
        "{err}"
    );
    let err = check(&["obj takes of kind: 0 k=3 ticks=3860"]).unwrap_err();
    assert!(err.contains("the code of a test"), "{err}");
    let err = check(&["obj hold kind ticks: 52=3801"]).unwrap_err();
    assert!(
        err.contains("clean memory") && err.contains("3801"),
        "{err}"
    );
    assert!(check(&["obj hold kind ticks: 9=4000"]).is_ok());
    // The commands of other CPUs are judged by OBJ_HOLD_MAX.
    assert!(check(&["obj hold kind ticks: 55=3900"]).is_ok());
    let hold = |n| {
        let lines = [format!("obj hold kind ticks: 55={n}")];
        check_obj_hold("t", &obj_holds(&lines).unwrap())
    };
    assert!(hold(3_900).is_ok());
    let err = hold(4_001).unwrap_err();
    assert!(err.contains("past OBJ_HOLD_MAX"), "{err}");
    assert!(check(&["obj takes of kind: x k=1 ticks=1"]).is_err());
}

#[test]
fn blocking_time_is_the_longest_row_but_threads() {
    let line = |what, rows: &'static [&'static str], ticks: &[u64]| (what, rows, ticks.to_vec());
    let memory = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    let timers = [1, 2, 3, 4];
    let teardown = [5, 15, 1, 24, 2, 3, 42, 30, 20, 21, 7, 128];
    let mut measured = vec![
        line("ipc round trip", &ROUND_TRIP_ROWS, &[1, 2, 3, 4, 5, 99_999]),
        line("memory portions", &MEMORY_PORTION_ROWS, &memory),
        line("timer portions", &TIMER_PORTION_ROWS, &timers),
        line("interrupt path", &INTERRUPT_PATH_ROWS, &[1, 2, 3, 4]),
        line("device window", &WINDOW_ROWS, &[1, 2, 3, 0, 0, 0, 0]),
        line("upcall", &UPCALL_ROWS, &[1, 2, 3, 4, 5]),
        line("teardown portions", &TEARDOWN_ROWS, &teardown),
    ];
    assert_eq!(
        blocking_time(&measured),
        ("teardown portions", "teardown_threads", 42)
    );
    measured[6].2 = vec![5, 15, 1, 24, 2, 3, 18, 30, 20, 21, 7, 50_000];
    assert_eq!(
        blocking_time(&measured),
        ("teardown portions", "child_threads", 30)
    );
    // The longest portion of any teardown is B as well.
    measured[6].2[10] = 31;
    assert_eq!(
        blocking_time(&measured),
        ("teardown portions", "teardown_any", 31)
    );
    measured[6].2[10] = 7;
    // A memory portion above every teardown row is B.
    measured[1].2[8] = 31;
    assert_eq!(
        blocking_time(&measured),
        ("memory portions", "first_map", 31)
    );
    // So is the timer queue's, and a device window's.
    measured[2].2[1] = 32;
    assert_eq!(blocking_time(&measured), ("timer portions", "fire", 32));
    measured[4].2[1] = 33;
    assert_eq!(blocking_time(&measured), ("device window", "map", 33));
    // An upcall call is a stretch of its own as well.
    measured[5].2[4] = 34;
    assert_eq!(blocking_time(&measured), ("upcall", "return", 34));
}

/// A child's panic is its place and its message on two whole lines, and
/// nothing else passes for it.
#[test]
fn child_panic_is_two_whole_lines() {
    let place = format!("{CHILD_PANIC_AT}42:5:");
    let good = [place.clone(), CHILD_PANIC.to_string()];
    assert_eq!(child_panic_comes_whole(&good), Ok(()));
    for bad in [
        [place.clone(), format!("{CHILD_PANIC} more")],
        [format!("{CHILD_PANIC_AT}42:"), CHILD_PANIC.to_string()],
        [format!("{CHILD_PANIC_AT}42:5"), CHILD_PANIC.to_string()],
        [CHILD_PANIC.to_string(), place.clone()],
    ] {
        assert!(child_panic_comes_whole(&bad).is_err(), "{bad:?}");
    }
}

/// Runs end with PSCI SYSTEM_OFF on every machine (spec 14): the exit
/// through `hlt #0xf000`, an undefined instruction under HVF, is gone
/// from the kernel, the programs, xtask and the documents. The word is
/// built here so that this test finds neither its text nor its name.
#[test]
fn no_semihosting_left() {
    let word = ["semi", "hosting"].concat();
    let own_name = format!("fn no_{word}_left() {{");
    let mut found: Vec<_> = texts(&[
        "kernel",
        "karch",
        "kboot",
        "kcore",
        "lib",
        "services",
        "tests",
        "xtask",
        "docs",
        "README.md",
    ])
    .into_iter()
    .filter(|(_, text)| {
        text.lines()
            .any(|l| l.to_lowercase().contains(&word) && l.trim() != own_name)
    })
    .map(|(name, _)| name)
    .collect();
    found.sort();
    assert!(found.is_empty(), "{word} in {found:?}");
}

/// The state of a thread's entry is its own: the CPU that runs the thread
/// changes it, with no lock (a request from another CPU reaches it by a
/// command that the owner executes, SMP stage 4). So no call that
/// changes it outside the kernel tests has `locked(` on its line or in
/// the six lines before it; `request`, which another thread makes,
/// runs under the lock of the objects.
#[test]
fn upcall_state_changes_of_a_thread_run_without_a_lock() {
    let calls = [
        ".bind(",
        ".control(",
        ".control_basic(",
        ".take(",
        ".fault(",
        ".prepare(",
        ".returned(",
    ];
    let mut locked = Vec::new();
    let mut seen = 0;
    let mut requests = 0;
    for (name, text) in texts(&["kernel/src"]) {
        if name.starts_with("kernel/src/ktest") {
            continue;
        }
        let lines: Vec<_> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let is_upcall =
                line.contains("upcall") || (n > 0 && lines[n - 1].trim_end().ends_with(".upcall"));
            if !is_upcall {
                continue;
            }
            if line.contains(".request(") {
                requests += 1;
                let from = n.saturating_sub(12);
                assert!(
                    lines[from..=n]
                        .iter()
                        .any(|l| l.contains("interrupt_if") || l.contains("locked(")),
                    "a request of an entry outside the lock: {name}:{}",
                    n + 1
                );
            }
            if !calls.iter().any(|c| line.contains(c)) {
                continue;
            }
            seen += 1;
            let from = n.saturating_sub(6);
            if lines[from..=n].iter().any(|l| l.contains("locked(")) {
                locked.push(format!("{name}:{}", n + 1));
            }
        }
    }
    assert!(
        seen >= 7,
        "the scan found {seen} calls, expected at least 7"
    );
    assert_eq!(requests, 1, "the scan found {requests} requests");
    assert!(
        locked.is_empty(),
        "upcall state of a thread changed under a lock: {locked:?}"
    );
}

/// The order of locks is in kernel/src/obj.rs: `OBJ`, then the ticket of
/// each CPU's cleanup queue, are the locks the CPUs share, and what a CPU
/// alone owns takes none. So outside the kernel tests no
/// `kcore::sync::Lock` guards kernel data, a ticket is only in obj.rs and
/// in `Local::queue_spin`, `Own` cells live only in `Local` (local.rs), and the
/// data `OBJ` guards are the five that the order names: a new lock or
/// datum has to change this list, and so decide its place in the order.
/// A timing line of a service inside a long line of posix-procs goes
/// out of it, and the rest of the line joins it again.
#[test]
fn a_service_line_inside_a_split_line_goes_back_out() {
    let lines: Vec<String> = [
            "posix-procs: names quota: process 1, quota 552 pages, used 513 pservice wait: 10 kind 64 29846 ticks of 31452",
            "ages, remaining 39",
            "posix-procs: steps done",
        ]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
    assert_eq!(
        qemu::rejoin_lines(&lines),
        [
            "service wait: 10 kind 64 29846 ticks of 31452",
            "posix-procs: names quota: process 1, quota 552 pages, used 513 pages, remaining 39",
            "posix-procs: steps done",
        ]
    );
}

/// A table line of a service inside the line of the reclamation commit of the names probe
/// (ci run of 19 November): the line goes back out, the probe's line is whole again, and the
/// check of the names lines reads it.
#[test]
fn a_table_line_inside_the_reclamation_line_goes_back_out() {
    let whole = "posix-procs: names bounds reclaim: 32 nodes with pages, backlog 32 -> 33, pages 33 -> 32, commit 12488 ticks, 0 restarts";
    let (head, tail) =
        whole.split_at("posix-procs: names bounds reclaim: 32 nodes with pages, bac".len());
    let table = "service table: 1 kind 28 9834 ticks detail 0 preempts 0";
    let split: Vec<String> = [format!("{head}{table}"), tail.to_owned()].into();
    assert_eq!(
        qemu::rejoin_lines(&split),
        [table.to_owned(), whole.to_owned()]
    );
    // The same with a line of the heartbeat.
    let note = "service heartbeat: a stale expiry, armed again (period 250000000 ns, priority 50)";
    let split: Vec<String> = [format!("{head}{note}"), tail.to_owned()].into();
    assert_eq!(
        qemu::rejoin_lines(&split),
        [note.to_owned(), whole.to_owned()]
    );
    // The names check reads the log with the line split.
    let mut log = names_log(
        "posix-procs: names volley: 16 processes of 7 threads, 112 renames, all done, the most repeats of JOBS_FULL of one thread 13, the most restarts of one rename 3, the longest rename 40000 ticks",
    );
    let at = log.iter().position(|l| l == whole).unwrap();
    log.splice(at..=at, [format!("{head}{table}"), tail.to_owned()]);
    let log = qemu::rejoin_lines(&log);
    assert!(names_lines(&log).is_ok(), "{:?}", names_lines(&log));
}

/// The audit line of ramfs inside a long line of posix-procs goes out
/// of it as well (ci run 41463516603).
#[test]
fn an_audit_line_of_ramfs_inside_a_split_line_goes_back_out() {
    let lines: Vec<String> = [
        "posix-procs: names quota: process 8, quota 576 pages, used 294 pramfs: audit round 67",
        "ages, remaining 282 pages, refused stack 1159168 bytes, eighth ordinary stack 65536 bytes",
    ]
    .iter()
    .map(|l| (*l).to_owned())
    .collect();
    assert_eq!(
        qemu::rejoin_lines(&lines),
        [
            "ramfs: audit round 67",
            "posix-procs: names quota: process 8, quota 576 pages, used 294 pages, remaining 282 pages, refused stack 1159168 bytes, eighth ordinary stack 65536 bytes",
        ]
    );
}

/// The same for the long lines of the close tests of the lifetime probe.
#[test]
fn an_audit_line_of_ramfs_inside_a_line_of_the_close_tests_goes_back_out() {
    let lines: Vec<String> = [
        "RAM close event: exact replay, stale body, physical I/O andramfs: audit round 39",
        " 32-reference birth cleanup ok, ticks=12",
        "posix-procs: pending WAIT of a dead process leaves nothing in the service ok",
    ]
    .iter()
    .map(|l| (*l).to_owned())
    .collect();
    assert_eq!(
        qemu::rejoin_lines(&lines),
        [
            "ramfs: audit round 39",
            "RAM close event: exact replay, stale body, physical I/O and 32-reference birth cleanup ok, ticks=12",
            "posix-procs: pending WAIT of a dead process leaves nothing in the service ok",
        ]
    );
}

#[test]
fn locks_of_the_kernel_are_the_ones_the_order_names() {
    // DEVICES and LPI_MAP: the MSI devices by DeviceID and the free LPIs
    // (msi.rs, irq.rs).
    const GUARDED: [&str; 7] = [
        "FRAMES", "METADATA", "ROOTS", "ASIDS", "TOKENS", "DEVICES", "LPI_MAP",
    ];
    let mut found = Vec::new();
    let mut guarded = Vec::new();
    for (name, text) in texts(&["kernel/src"]) {
        if name.starts_with("kernel/src/ktest") {
            continue;
        }
        for (n, line) in text.lines().enumerate() {
            let at = format!("{name}:{}", n + 1);
            if line.contains("kcore::sync::Lock") || line.contains("Lock<") {
                found.push(format!("{at}: a kcore Lock"));
            }
            // The second lock of the order: the ticket of a CPU's cleanup
            // queue (obj.rs).
            let queue_lock = name == "kernel/src/local.rs" && line.contains("queue_spin");
            // The third: ITS_LOCK of the ITS command queue, never taken
            // with OBJ (arch/its.rs, obj.rs).
            let its_lock = name == "kernel/src/arch/its.rs";
            if name != "kernel/src/obj.rs" && line.contains("Ticket") && !queue_lock && !its_lock {
                found.push(format!("{at}: a ticket outside obj.rs"));
            }
            if name != "kernel/src/local.rs" && line.contains("Own<") {
                found.push(format!("{at}: an Own cell outside local.rs"));
            }
            if line.starts_with("static ") && line.contains("Guarded<")
                || line.starts_with("pub static ") && line.contains("Guarded<")
            {
                let datum = line
                    .split("static ")
                    .nth(1)
                    .and_then(|rest| rest.split(':').next())
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                guarded.push(datum);
            }
        }
    }
    assert!(found.is_empty(), "locks the order does not name: {found:?}");
    guarded.sort();
    let mut expected: Vec<String> = GUARDED.iter().map(|s| (*s).to_owned()).collect();
    expected.sort();
    assert_eq!(guarded, expected, "data under OBJ are not the named ones");
    let obj = std::fs::read_to_string(workspace_root().unwrap().join("kernel/src/obj.rs")).unwrap();
    assert!(
        obj.contains("The order of locks is this module's"),
        "the order of locks is not written in obj.rs"
    );
}

/// The gate before EL0 is one atomic byte: the hot path reads it as a
/// hint and `park_selected` decides under the scheduler's lock, and each
/// change (suspend, continue, end) writes it with Release.
#[test]
fn process_gate_is_read_relaxed_and_written_release() {
    let text = std::fs::read_to_string(root().join("kernel/src/process/control.rs"))
        .expect("the file of process control");
    let hot = text
        .split("pub fn park_if_suspended")
        .nth(1)
        .and_then(|rest| rest.split("\n}\n").next())
        .expect("park_if_suspended");
    assert!(
        hot.contains("stops(process.as_ptr()") && hot.contains("park_selected"),
        "the hot read does not hand over to park_selected"
    );
    for write in [
        "fetch_or(SUSPENDED, Ordering::Release)",
        "fetch_and(!SUSPENDED, Ordering::Release)",
        "fetch_or(ENDING, Ordering::Release)",
        "fetch_or(DEBUG, Ordering::Release)",
        "fetch_and(!DEBUG, Ordering::Release)",
    ] {
        assert!(text.contains(write), "no {write}");
    }
    assert!(!text.contains("suspended: bool"));
}

/// The count of timers of the system checks its bound and counts in one
/// step (kcore::sync::Budget), and nothing reads it apart.
#[test]
fn system_timers_are_counted_in_one_step() {
    let text =
        std::fs::read_to_string(root().join("kernel/src/timer.rs")).expect("the file of timers");
    assert!(text.contains("CREATED.take(MAX_SYSTEM_TIMERS)"));
    assert!(!text.contains("CREATED.load") && !text.contains("CREATED.count"));
}

/// The kernel tests wake their threads through timers of programs
/// (spec 10): the test builds keep no deadline of their own for the
/// kernel's timer to serve besides the programs' timers.
/// Two jobs of one probe family (a probe and its breaks write one image name) get different
/// files with the same content, and one lock serves one name only.
#[test]
fn two_jobs_of_one_image_name_boot_different_files() {
    let shared = std::env::temp_dir().join(format!("stafeto-private-test-{}.img", unique_id()));
    std::fs::write(&shared, b"image").unwrap();
    let first = private_image("boot-family.img", &shared).unwrap();
    let second = private_image("boot-family.img", &shared).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, shared);
    assert_eq!(std::fs::read(&first).unwrap(), b"image");
    std::fs::write(&shared, b"other").unwrap();
    assert_eq!(std::fs::read(&second).unwrap(), b"image");
    assert!(Arc::ptr_eq(
        &image_lock("boot-family.img"),
        &image_lock("boot-family.img")
    ));
    assert!(!Arc::ptr_eq(
        &image_lock("boot-family.img"),
        &image_lock("boot-other.img")
    ));
    for f in [first, second, shared] {
        let _ = std::fs::remove_file(f);
    }
}

/// A job's private image and its directory of ELF files are removed when the job ends; those
/// of the cache stay until the run ends; a failed job keeps its own when asked to.
#[test]
fn private_images_go_when_their_job_ends() {
    let dir = std::env::temp_dir().join(format!("stafeto-release-test-{}", unique_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let make = |stem: &str| {
        let image = dir.join(format!("{stem}.img"));
        std::fs::write(&image, b"image").unwrap();
        std::fs::create_dir_all(image.with_extension("")).unwrap();
        std::fs::write(image.with_extension("").join("probe"), b"elf").unwrap();
        image
    };
    let (own, cached) = (make("own"), make("cached"));
    keep_for_release(&own);
    cached_write(|| keep_for_release(&cached));
    release_private_images(false);
    assert!(!own.exists() && !own.with_extension("").exists());
    assert!(cached.exists() && cached.with_extension("").join("probe").exists());
    release_cached_private_images(false);
    assert!(!cached.exists() && !cached.with_extension("").exists());
    // Another thread's list is its own.
    let other = make("other");
    std::thread::scope(|s| {
        s.spawn(|| keep_for_release(&other));
    });
    release_private_images(false);
    assert!(other.exists());
    std::thread::scope(|s| {
        s.spawn(|| release_private_images(false));
    });
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn kernel_tests_keep_no_deadline_of_their_own() {
    let found: Vec<_> = texts(&["kernel/src"])
        .into_iter()
        .filter(|(name, text)| {
            text.contains("el0::deadline")
                || (name.starts_with("kernel/src/ktest") && text.contains("fn deadline("))
        })
        .map(|(name, _)| name)
        .collect();
    assert!(found.is_empty(), "a test deadline in {found:?}");
}

/// A mark of a boot image takes its value in every place that holds it, filled with NUL.
#[test]
fn a_value_is_written_after_every_mark_of_an_image() {
    let mut bytes = b"..K=....|K=....".to_vec();
    super::set_mark(&mut bytes, b"K=", b"12", 4).expect("two marks");
    assert_eq!(bytes, b"..K=12\0\0|K=12\0\0");
    assert!(super::set_mark(&mut bytes, b"M=", b"1", 4).is_err());
    assert!(super::set_mark(&mut bytes, b"K=", b"12345", 4).is_err());
    assert!(super::set_mark(&mut b"K=..".to_vec(), b"K=", b"1", 4).is_err());
}

#[test]
fn a_cargo_build_has_a_line_with_its_words_its_variables_and_its_seconds() {
    let took = std::time::Duration::from_millis(12_340);
    let mut build = cargo();
    build.args([
        "build",
        "--release",
        "--package",
        "init",
        "--features",
        "init/x",
    ]);
    build.env("STAFETO_X", "1").env_remove("STAFETO_Y");
    assert_eq!(
        cargo_build_line(&build, took).as_deref(),
        Some("== cargo: 12.3 s: build --release --package init --features init/x [STAFETO_X=1]")
    );
    let mut test = cargo();
    test.args(["test", "--package", "datafs"]);
    assert_eq!(cargo_build_line(&test, took), None);
    let mut other = Command::new("python3");
    other.arg("build");
    assert_eq!(cargo_build_line(&other, took), None);
}

/// A kernel test that has nothing to run on this machine says so (`NEEDS_*` of ktest.rs): one that
/// returns `Ok` reads as passed.
#[test]
fn a_kernel_test_with_nothing_to_run_says_why() {
    let silent = |text: &str| {
        let lines: Vec<_> = text.lines().map(str::trim).collect();
        lines.windows(2).any(|w| {
            (w[0].contains("smp::cpus() < ") || w[0].contains("its::present()"))
                && w[0].starts_with("if ")
                && w[1] == "return Ok(());"
        })
    };
    let dir = root().join("kernel/src");
    let (mut files, mut dirs) = (vec![dir.join("ktest.rs")], vec![dir.join("ktest")]);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                files.push(path);
            }
        }
    }
    assert!(files.len() > 5);
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!silent(&text), "{}", path.display());
    }
    assert!(silent("if crate::smp::cpus() < 2 {\n    return Ok(());"));
}

/// The threads of the services stand on stacks with a guard page (`rt::GuardedStack`).
#[test]
fn no_service_has_a_stack_without_a_guard() {
    let mut dirs = vec![root().join("services")];
    let mut seen = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                seen += text.matches("GuardedStack::new()").count();
                let open = text.lines().find(|l| {
                    l.contains(" Stack::new()")
                        || l.contains("rt::Stack::new()")
                        || (l.contains("use ") || l.contains("rt::")) && l.contains(" Stack as ")
                        || l.contains("{Stack as ")
                        || l.contains("rt::Stack as ")
                });
                assert_eq!(open, None, "{}", path.display());
            }
        }
    }
    assert!(seen > 20, "{seen}");
}

/// The names of the channels in `text`, a service's source, that have a timer at the ceiling of a
/// row and are no wait channel: an expiry taken from one lifts the thread to the ceiling until its
/// next `receive`, whatever it does before.
fn lending_channels_with_a_timer_at_the_ceiling(text: &str) -> Vec<&str> {
    let timers = text.lines().filter(|l| l.contains(".ceiling)"));
    timers
        .filter_map(|l| l.split_once("timer_create(&")?.1.split(',').next())
        .filter(|name| !text.contains(&format!("let {name} = sys::channel_create_wait(")))
        .collect()
}

#[test]
fn a_timer_at_the_ceiling_stands_on_a_wait_channel() {
    let mut seen = 0;
    for path in [
        "services/datafs/src/worker.rs",
        "services/layerd/src/worker.rs",
        "services/pkgd/src/worker.rs",
    ] {
        let text = std::fs::read_to_string(root().join(path)).unwrap();
        assert_eq!(
            lending_channels_with_a_timer_at_the_ceiling(&text),
            [""; 0],
            "{path}"
        );
        seen += text.matches("channel_create_wait(").count();
    }
    assert!(seen >= 4, "{seen}");
    let lending = "let jobs = sys::channel_create(base)?;\nsys::timer_create(&jobs, ROW.ceiling)";
    assert_eq!(
        lending_channels_with_a_timer_at_the_ceiling(lending),
        ["jobs"]
    );
}

/// The vendored font is the files its PIN names (third-party/spleen).
#[test]
fn the_files_of_spleen_have_the_digests_of_their_pin() {
    let dir = root().join("third-party/spleen");
    let pin = std::fs::read_to_string(dir.join("PIN")).unwrap();
    let mut checked = Vec::new();
    for line in pin.lines() {
        let Some((digest, file)) = line
            .strip_prefix("sha256 ")
            .and_then(|rest| rest.split_once(' '))
        else {
            continue;
        };
        let bytes = std::fs::read(dir.join(file)).unwrap();
        let mut buf = [0; 64];
        let found = pkgfmt::sha::hex(&pkgfmt::sha::sha256(&bytes), &mut buf).to_string();
        assert_eq!(found, digest, "{file}");
        checked.push(file);
    }
    assert_eq!(
        checked,
        ["LICENSE", "spleen-12x24.bdf", "spleen-8x16.bdf"],
        "third-party/spleen/PIN names each file of the font"
    );
    // The images and the release archives take the notice from docs/licenses.
    assert_eq!(
        std::fs::read(root().join("docs/licenses/spleen-2.3.0/LICENSE")).unwrap(),
        std::fs::read(dir.join("LICENSE")).unwrap(),
        "docs/licenses holds the notice of the font"
    );
}

/// The shell on the screen asks for no password. Its code is behind a feature of the service that
/// the probe alone sets, and no table but the probe's gives the service its argument.
#[test]
fn no_image_for_a_machine_has_the_shell_on_the_screen() {
    fn sources(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                // Without white space a row says the same on one line and on several.
                out.push((path, text.split_whitespace().collect()));
            }
        }
    }
    let mut tables = Vec::new();
    sources(&root().join("services/init/src/table"), &mut tables);
    let whole = root().join("services/init/src/table.rs");
    let text = std::fs::read_to_string(&whole).unwrap();
    tables.push((whole, text.split_whitespace().collect()));
    assert!(tables.len() > 10, "{}", tables.len());
    for (path, text) in tables {
        let has = text.contains("b\"shell\"") || text.contains("--screen\\0");
        assert_eq!(has, path.ends_with("table/screen.rs"), "{}", path.display());
    }
    let mut programs = Vec::new();
    sources(&root().join("xtask/src"), &mut programs);
    let mut images = 0;
    let program = concat!("\"screen\",", "\"screen\",");
    for (path, text) in programs {
        if path.ends_with("screen_probe.rs") {
            continue;
        }
        for (at, _) in text.match_indices(program) {
            let row = &text[at..];
            let row = &row[..row.find(')').unwrap_or(row.len())];
            assert!(
                row.trim_end_matches(',').ends_with("&[]"),
                "{}: {row}",
                path.display()
            );
            images += 1;
        }
    }
    assert!(images >= 1, "the board's image");
}
