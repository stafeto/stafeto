// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The table of `docs/levels.md` against the table of the crate `lib/levels`, and the places that
//! take a level from the crate. Every row of the page (thread, level, ceiling, other level,
//! budget, period, way and the file that sets it) must be the row of the crate, a row nobody
//! has and a row the page lacks each fail the test, so a level that moves in the code stops until
//! the page says the same. A second test reads the sources that were converted to take their
//! levels from the crate and fails on a level, a ceiling or a budget written there as a number.
//! The text check covers the records of the services and drivers in the tables of init, the
//! level constants of the workers, and the budgets of the tables (see `no_literal_*`); it does
//! not see a level a program computes (the base of the service plus one, the client's level), and
//! it leaves the records of the test programs and probes their numbers.

#[cfg(test)]
mod tests {
    use levels::{Row, TABLE};
    use std::collections::BTreeMap;

    const DOC: &str = "docs/levels.md";
    const HEADING: &str = "## The table of today's levels";

    fn text_of(path: &str) -> String {
        let file = crate::root().join(path);
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    }

    /// The cells of a row, as the page writes them.
    fn cells(r: &Row) -> Vec<String> {
        let dash = || "-".to_owned();
        let (c, t, low, cpu) = match r.budget {
            Some(b) => (
                (b.c_ns / 1_000).to_string(),
                (b.t_ns / 1_000).to_string(),
                b.low.to_string(),
                b.cpu.to_string(),
            ),
            None => (dash(), dash(), dash(), dash()),
        };
        vec![
            r.name.to_owned(),
            r.level.to_string(),
            r.ceiling.to_string(),
            if r.other == 0 {
                dash()
            } else {
                r.other.to_string()
            },
            c,
            t,
            low,
            cpu,
            r.how.label().to_owned(),
            r.set_in.to_owned(),
        ]
    }

    const COLUMNS: [&str; 10] = [
        "thread",
        "level",
        "ceiling",
        "other level",
        "C (us)",
        "T (us)",
        "low",
        "CPU",
        "how it moves",
        "where it is set",
    ];

    /// The rows of the table of the page: name to cells.
    fn page_rows() -> BTreeMap<String, Vec<String>> {
        let text = text_of(DOC);
        let mut lines = text.lines().skip_while(|l| *l != HEADING);
        assert!(lines.next().is_some(), "{DOC} has no line {HEADING:?}");
        let mut rows = BTreeMap::new();
        for line in lines {
            if line.starts_with("## ") {
                break;
            }
            if !line.trim_start().starts_with('|') {
                continue;
            }
            let cells: Vec<String> = line
                .trim()
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().trim_matches('`').to_owned())
                .collect();
            if cells[0] == COLUMNS[0] || cells[0].starts_with("---") {
                continue;
            }
            assert_eq!(
                cells.len(),
                COLUMNS.len(),
                "{DOC}: the row {:?} has {} cells, the table has {}",
                cells[0],
                cells.len(),
                COLUMNS.len()
            );
            assert!(
                rows.insert(cells[0].clone(), cells.clone()).is_none(),
                "{DOC}: the row {:?} is twice",
                cells[0]
            );
        }
        rows
    }

    #[test]
    fn the_page_header_names_the_columns() {
        let text = text_of(DOC);
        let header = text
            .lines()
            .skip_while(|l| *l != HEADING)
            .find(|l| l.trim_start().starts_with('|'))
            .unwrap_or_else(|| panic!("{DOC} has no table under {HEADING:?}"));
        let names: Vec<&str> = header
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        assert_eq!(names, COLUMNS, "{DOC}: the header of the table");
    }

    #[test]
    fn the_page_is_the_table_of_the_crate() {
        let page = page_rows();
        let mut wrong = Vec::new();
        for r in TABLE {
            let want = cells(r);
            match page.get(r.name) {
                None => wrong.push(format!(
                    "{DOC}: no row {:?}; add it (lib/levels has it)",
                    r.name
                )),
                Some(have) => {
                    for ((column, a), b) in COLUMNS.iter().zip(have).zip(&want) {
                        if a != b {
                            wrong.push(format!(
                                "{DOC}: the row {:?}, column {column:?}: the page says {a:?}, lib/levels has {b:?}; edit {DOC} to say what lib/levels/src/lib.rs holds (change lib/levels only with a change of the system's behaviour)",
                                r.name
                            ));
                        }
                    }
                }
            }
        }
        for name in page.keys() {
            if !TABLE.iter().any(|r| r.name == name) {
                wrong.push(format!(
                    "{DOC}: the row {name:?} has no row in lib/levels; remove it from the page or add it to lib/levels/src/lib.rs"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_file_a_row_names_exists() {
        for r in TABLE {
            let file = crate::root().join(r.set_in);
            assert!(
                file.is_file(),
                "lib/levels: the row {:?} says it is set in {}, which is no file; edit lib/levels/src/lib.rs and {DOC}",
                r.name,
                r.set_in
            );
        }
    }

    /// The text of the page's rows, one line per row, for pasting into the page after a change of
    /// the crate: `cargo test -p xtask levels_doc -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn print_the_rows() {
        println!("| {} |", COLUMNS.join(" | "));
        println!("|{}|", vec!["---"; COLUMNS.len()].join("|"));
        for r in TABLE {
            let mut c = cells(r);
            c[0] = format!("`{}`", c[0]);
            println!("| {} |", c.join(" | "));
        }
    }

    /// The programs of the tables of init that are services, drivers and the process, clock and
    /// pipe services: a record of one of them takes `priority` and `ceiling` from the crate.
    const SERVICE_PROGRAMS: &[&str] = &[
        "uart",
        "virtio-console",
        "power",
        "virtio-rng",
        "entropy",
        "virtio-blk",
        "nvme-blk",
        "datafsd",
        "layerd",
        "datakey",
        "pkgd",
        "virtio-input",
        "virtio-gpu",
        "compositor",
        "desk",
        "tty",
        "netd",
        "ramfs",
        "pipe",
        "posix-process-service",
        "posix-clock-service",
    ];

    fn is_number(text: &str) -> bool {
        let text = text.trim().trim_end_matches(',');
        !text.is_empty() && text.chars().all(|c| c.is_ascii_digit() || c == '_')
    }

    /// The files of the tables of init.
    fn table_files() -> Vec<String> {
        let dir = crate::root().join("services/init/src/table");
        let mut files: Vec<String> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".rs"))
            .map(|n| format!("services/init/src/table/{n}"))
            .collect();
        files.sort();
        files
    }

    #[test]
    fn no_literal_level_of_a_service_record_in_the_tables_of_init() {
        let mut wrong = Vec::new();
        for file in table_files() {
            let text = text_of(&file);
            let mut program = "";
            let mut in_tests = false;
            for (i, line) in text.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("#[cfg(test)]") {
                    in_tests = true;
                }
                if in_tests {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("program: \"") {
                    program = rest.split('"').next().unwrap_or("");
                }
                for key in ["priority: ", "ceiling: "] {
                    if let Some(value) = t.strip_prefix(key)
                        && is_number(value)
                        && SERVICE_PROGRAMS.contains(&program)
                    {
                        wrong.push(format!(
                            "{file}:{}: the record of {program:?} writes `{t}`; take it from lib/levels",
                            i + 1
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn no_literal_budget_in_the_tables_of_init() {
        // The budgets of the services are built from lib/levels (`Budget::of`). The two budgets
        // of the probe `service-budget` (ramfs.rs) and the two of the probe `burner`
        // (journal.rs) are the test records' own numbers.
        let allowed = [
            ("services/init/src/table/ramfs.rs", 2),
            ("services/init/src/table/journal.rs", 2),
        ];
        let mut wrong = Vec::new();
        for file in table_files() {
            let text = text_of(&file);
            let body = text.split("#[cfg(test)]").next().unwrap();
            let found = body
                .lines()
                .filter(|l| l.trim_start().starts_with("Budget {"))
                .count();
            let max = allowed
                .iter()
                .find(|(f, _)| *f == file)
                .map_or(0, |(_, n)| *n);
            if found != max {
                wrong.push(format!(
                    "{file}: {found} budgets written as `Budget {{`, {max} allowed (the probes' own); a service's budget comes from lib/levels"
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn the_switch_of_the_network_service_takes_its_level_from_the_crate() {
        // The level of the switch thread, its channel and its timer (the stack's level plus one
        // before the map of #752) is `levels::NETD_SWITCH.level` in every place of the service.
        let mut wrong = Vec::new();
        for file in [
            "services/netd/src/main.rs",
            "services/netd/src/ena_service.rs",
            "services/netd/src/ena_switch.rs",
            "services/netd/src/switch.rs",
            "services/netd/src/switchlogic/mod.rs",
            "services/netd/src/instance.rs",
        ] {
            for (i, line) in text_of(file).lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("level + 1") || code.contains("level+1") {
                    wrong.push(format!(
                        "{file}:{}: `{}` computes a level from another; the switch's level is `switch_level(level)`, which takes it from lib/levels",
                        i + 1,
                        line.trim()
                    ));
                }
            }
        }
        let logic = text_of("services/netd/src/switchlogic/mod.rs");
        assert!(
            logic.contains("levels::NETD_SWITCH.level"),
            "services/netd/src/switchlogic/mod.rs: `switch_level` does not take the level from lib/levels"
        );
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The modules that run on the switch thread of the network service (`switch.rs` and
    /// `ena_switch.rs` are its two loops; the rest is what they call: the routing, the rings, the
    /// lanes and the gates): the `calls_at` of the record of the service (48, not the switch's
    /// 58) holds only while none of them calls a service.
    const SWITCH_MODULES: &[&str] = &[
        "services/netd/src/switch.rs",
        "services/netd/src/ena_switch.rs",
        "services/netd/src/ring.rs",
        "services/netd/src/lanes.rs",
        "services/netd/src/gates.rs",
        "services/netd/src/spsc.rs",
        "services/netd/src/frames.rs",
        "services/netd/src/switchlogic/mod.rs",
        "services/netd/src/switchlogic/commands.rs",
        "services/netd/src/switchlogic/ring.rs",
        "services/netd/src/switchlogic/route.rs",
        "services/netd/src/switchlogic/sums.rs",
        "services/netd/src/switchlogic/tables.rs",
        "services/netd/src/switchlogic/tso.rs",
    ];

    /// The calls of the system the switch thread makes: notifications, its timer and channel,
    /// the interrupt, its own thread and the console (`rt::println`, which `uart`, above the
    /// switch, serves). Any other call is a decision for the table of levels.
    const SWITCH_SYS_CALLS: &[&str] = &[
        "notify",
        "timer_set",
        "timer_cancel",
        "timer_create",
        "receive",
        "irq_ack",
        "thread_start",
        "thread_create",
        "thread_ran",
        "thread_ran_preempts",
        "process_exit",
        "self_thread",
        "handle_label",
        "budget_info",
        "stamps_read",
    ];

    /// What a module of the switch's thread would need to call a service: a session of the file
    /// service, the entropy service, the process service, a connection, a call.
    const SWITCH_FORBIDDEN: &[&str] = &[
        "rt::fs",
        "Files",
        "files::",
        "seed::",
        "rt::service::connect",
        "rt::service::Session",
        "posix_fs",
        "proto_fs",
        "proto_entropy",
        "proto_process",
        ".call(",
        "sys::call",
        "sys::send",
        "sys::reply",
        "sys::close",
    ];

    /// The code of `text` outside comments, with the line numbers.
    fn code_lines(text: &str) -> Vec<(usize, &str)> {
        text.lines()
            .enumerate()
            .map(|(i, l)| (i + 1, l.split("//").next().unwrap_or("")))
            .collect()
    }

    /// The offences of the text of one module of the switch's thread: a call of the system off the
    /// list, or a name that belongs to a service's client.
    fn switch_offences(file: &str, text: &str) -> Vec<String> {
        let mut wrong = Vec::new();
        for (line, code) in code_lines(text) {
            for bad in SWITCH_FORBIDDEN {
                if code.contains(bad) {
                    wrong.push(format!(
                        "{file}:{line}: `{}` reaches a service (`{bad}`); the switch stands at {} and the record's `calls_at` holds only while no module of its thread calls a service",
                        code.trim(),
                        levels::NETD_SWITCH.level
                    ));
                }
            }
            let mut rest = code;
            while let Some(at) = rest.find("sys::") {
                let name: String = rest[at + 5..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if name.starts_with(|c: char| c.is_ascii_lowercase())
                    && !SWITCH_SYS_CALLS.contains(&name.as_str())
                {
                    wrong.push(format!(
                        "{file}:{line}: `sys::{name}` is no call the switch thread may make (list: {SWITCH_SYS_CALLS:?}); a call that waits for a service needs the switch's level in the table first"
                    ));
                }
                rest = &rest[at + 5..];
            }
        }
        wrong
    }

    /// `Record::calls_at` of the network service says 48 while its switch stands at 58: the
    /// kernel lends a level to a service only up to the service's own ceiling, so a call of the
    /// switch to the RAM file service or the entropy service (ceiling 48) would wait behind the
    /// levels 49 to 57 with nothing to catch it. This test holds the statement.
    #[test]
    fn the_switch_thread_calls_no_service() {
        let mut wrong = Vec::new();
        for file in SWITCH_MODULES {
            wrong.extend(switch_offences(file, &text_of(file)));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_call_of_a_service_in_a_module_of_the_switch_is_found() {
        // The deliberate faults of the test above, in the text of a module.
        for (text, what) in [
            ("let f = rt::fs::open(\"/etc/netd.conf\");", "rt::fs"),
            ("let key = seed::take(&entropy, &c, 1, t);", "seed::"),
            ("let r = sys::call(&channel, &msg);", "sys::call"),
            ("sys::send(&channel, &msg);", "sys::send"),
            ("let s = sys::session_open(&files);", "sys::session_open"),
        ] {
            let wrong = switch_offences("x.rs", text);
            assert!(wrong.iter().any(|w| w.contains(what)), "{text}: {wrong:?}");
        }
        // What the thread does today passes, and a comment passes.
        let fine = "sys::notify(&c, 1);\nsys::timer_set(&t, 5); // sys::call is no call here\nrt::println!(\"x\");";
        assert!(switch_offences("x.rs", fine).is_empty());
    }

    #[test]
    fn no_literal_level_constant_of_a_worker() {
        // The constants of the services' own threads: each line of the constant must take
        // its number from lib/levels.
        let constants: &[(&str, &[&str])] = &[
            (
                "services/layerd/src/worker.rs",
                &["LEVEL", "LEVEL_UNBUDGETED"],
            ),
            (
                "services/layerd/src/hasher.rs",
                &["LEVEL", "LEVEL_UNBUDGETED"],
            ),
            (
                "services/datafs/src/worker.rs",
                &["LEVEL", "LEVEL_BUDGETED"],
            ),
            ("services/pkgd/src/worker.rs", &["LEVEL"]),
            ("services/pkgd/src/shared.rs", &["MAIN_LEVEL"]),
            ("services/compositor/src/prep.rs", &["LEVEL_MAX"]),
            (
                "services/init/src/table/ramfs.rs",
                &[
                    "SERVICE_LEVEL",
                    "PROCESS_LEVEL",
                    "SERVICE_FREE",
                    "SERVICE_PERIOD_NS",
                    "SERVICE_LOW",
                ],
            ),
            ("services/init/src/serve.rs", &["MAIN"]),
            ("services/init/src/work.rs", &["WORKER_MAX", "WORKER_IDLE"]),
            (
                "proto/process/src/lib.rs",
                &["TTY_STEP_BELOW", "REJOIN_LEVEL"],
            ),
        ];
        let mut wrong = Vec::new();
        for (file, names) in constants {
            let text = text_of(file);
            for name in *names {
                let line = text
                    .lines()
                    .find(|l| {
                        let l = l.trim_start();
                        let l = l.strip_prefix("pub ").unwrap_or(l);
                        l.starts_with(&format!("const {name}: "))
                    })
                    .unwrap_or_else(|| panic!("{file} has no const {name}"));
                if !line.contains("levels::") {
                    wrong.push(format!(
                        "{file}: `{}` writes its number; take it from lib/levels",
                        line.trim()
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
