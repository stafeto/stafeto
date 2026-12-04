// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A listing of every level the tables of init and the worker constants hold, for the comparison
//! of two trees: `cargo test -p xtask levels_dump -- --ignored --nocapture print_the_levels`
//! prints a line for each record of each table (name, priority, ceiling, free, budgets with CPU,
//! C, T and `low`) and a line for each constant of a service's thread (the value, with the
//! constant's expression where it is not a number). Run on two trees, the two outputs differ
//! only where a level moved. The other test holds each record of a service to the row of
//! `lib/levels` of the same name.

#[cfg(test)]
mod tests {
    use init::table::{ALL_TABLES, Record};

    /// The constants of the service threads: file, name.
    const CONSTANTS: &[(&str, &str)] = &[
        ("services/layerd/src/worker.rs", "LEVEL"),
        ("services/layerd/src/worker.rs", "LEVEL_UNBUDGETED"),
        ("services/layerd/src/hasher.rs", "LEVEL"),
        ("services/layerd/src/hasher.rs", "LEVEL_UNBUDGETED"),
        ("services/datafs/src/worker.rs", "LEVEL"),
        ("services/datafs/src/worker.rs", "LEVEL_BUDGETED"),
        ("services/pkgd/src/worker.rs", "LEVEL"),
        ("services/pkgd/src/shared.rs", "MAIN_LEVEL"),
        ("services/compositor/src/prep.rs", "LEVEL_MAX"),
        ("services/init/src/table/ramfs.rs", "SERVICE_LEVEL"),
        ("services/init/src/table/ramfs.rs", "PROCESS_LEVEL"),
        ("services/init/src/table/ramfs.rs", "SERVICE_FREE"),
        ("services/init/src/table/ramfs.rs", "SERVICE_PERIOD_NS"),
        ("services/init/src/table/ramfs.rs", "SERVICE_LOW"),
        ("services/init/src/serve.rs", "MAIN"),
        ("services/init/src/work.rs", "WORKER_MAX"),
        ("services/init/src/work.rs", "WORKER_IDLE"),
        ("proto/process/src/lib.rs", "TTY_STEP_BELOW"),
        ("proto/process/src/lib.rs", "REJOIN_LEVEL"),
    ];

    /// The value of `levels::NAME.field` or `levels::NAME`.
    fn from_levels(expr: &str) -> Option<u64> {
        let path = expr.strip_prefix("levels::")?;
        let (name, field) = match path.split_once('.') {
            Some((n, f)) => (n, Some(f)),
            None => (path, None),
        };
        match (name, field) {
            ("SERVICE_FREE", None) => Some(levels::SERVICE_FREE.into()),
            ("SERVICE_LOW", None) => Some(levels::SERVICE_LOW.into()),
            ("SERVICE_PERIOD_NS", None) => Some(levels::SERVICE_PERIOD_NS),
            ("WORKER_MAX", None) => Some(levels::WORKER_MAX.into()),
            ("WORKER_IDLE", None) => Some(levels::WORKER_IDLE.into()),
            ("TTY_STEP_BELOW", None) => Some(levels::TTY_STEP_BELOW.into()),
            (name, Some(field)) => {
                let row = levels::find(&name.to_lowercase().replace('_', "-"))?;
                match field {
                    "level" => Some(row.level.into()),
                    "ceiling" => Some(row.ceiling.into()),
                    "other" => Some(row.other.into()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The value of the expression of a constant: a number, `N * MS`, or a path into lib/levels.
    fn value(expr: &str) -> Option<u64> {
        let expr = expr.trim();
        if let Some(v) = from_levels(expr) {
            return Some(v);
        }
        let mut product = 1u64;
        for factor in expr.split('*') {
            let factor = factor.trim();
            let n = if factor == "MS" {
                1_000_000
            } else {
                factor.replace('_', "").parse().ok()?
            };
            product *= n;
        }
        Some(product)
    }

    fn constant(file: &str, name: &str) -> (String, Option<u64>) {
        let path = crate::root().join(file);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
        let line = text
            .lines()
            .find(|l| {
                let l = l.trim_start();
                let l = l.strip_prefix("pub(crate) ").unwrap_or(l);
                let l = l.strip_prefix("pub ").unwrap_or(l);
                l.starts_with(&format!("const {name}: "))
            })
            .unwrap_or_else(|| panic!("{file} has no const {name}"));
        let expr = line
            .split_once('=')
            .and_then(|(_, r)| r.split_once(';'))
            .map(|(e, _)| e.trim().to_owned())
            .unwrap_or_else(|| panic!("{file}: const {name} has no value on its line"));
        let v = value(&expr);
        (expr, v)
    }

    fn record_line(t: usize, r: &Record) -> String {
        let mut line = format!(
            "table {t} {} priority {} ceiling {} free {}",
            r.name, r.priority, r.ceiling, r.free
        );
        for b in r.budgets {
            line.push_str(&format!(
                " budget {} cpu {} c_ns {} t_ns {} low {}",
                b.name, b.cpu, b.c_ns, b.t_ns, b.low
            ));
        }
        line
    }

    fn listing() -> String {
        let mut out = String::new();
        for (t, table) in ALL_TABLES.iter().enumerate() {
            for r in *table {
                out.push_str(&record_line(t, r));
                out.push('\n');
            }
        }
        for (file, name) in CONSTANTS {
            match constant(file, name) {
                (_, Some(v)) => out.push_str(&format!("const {file} {name} = {v}\n")),
                (expr, None) => out.push_str(&format!("const {file} {name} = ({expr})\n")),
            }
        }
        out
    }

    #[test]
    #[ignore]
    fn print_the_levels() {
        print!("{}", listing());
    }

    #[test]
    fn every_constant_has_a_value() {
        for (file, name) in CONSTANTS {
            assert!(
                constant(file, name).1.is_some(),
                "{file}: the constant {name} is no number and no path into lib/levels"
            );
        }
    }

    #[test]
    fn a_record_of_a_service_is_the_row_of_the_same_name() {
        // The records named like a row of lib/levels (the name of a service in the tables of
        // init) stand at the row's level and ceiling in every table, and a record with a budget
        // `serve` has the row's budget. The records of the other names (the probes, the images'
        // own names such as `net` and `gpu`) are not looked at.
        let rows = [
            ("uart", &levels::UART),
            ("ramfs", &levels::RAMFS),
            ("pipe", &levels::PIPE),
            ("tty", &levels::TTY),
            ("posix", &levels::POSIX),
            ("entropy", &levels::ENTROPY),
            ("rng", &levels::RNG),
            ("datafs", &levels::DATAFS),
            ("layerd", &levels::LAYERD),
            ("pkgd", &levels::PKGD),
            ("datakey", &levels::DATAKEY),
            ("input", &levels::INPUT),
            ("display", &levels::DISPLAY),
            ("desk", &levels::DESK),
            ("power", &levels::POWER),
        ];
        let mut seen = 0;
        let mut wrong = Vec::new();
        for (t, table) in ALL_TABLES.iter().enumerate() {
            for r in *table {
                let Some((_, row)) = rows.iter().find(|(n, _)| *n == r.name) else {
                    continue;
                };
                seen += 1;
                if (r.priority, r.ceiling) != (row.level, row.ceiling) {
                    wrong.push(format!(
                        "table {t}: {} stands at {}/{}, lib/levels has {}/{}",
                        r.name, r.priority, r.ceiling, row.level, row.ceiling
                    ));
                }
                if let (Some(b), Some(want)) =
                    (r.budgets.iter().find(|b| b.name == "serve"), row.budget)
                    && (b.cpu, b.c_ns, b.t_ns, b.low) != (want.cpu, want.c_ns, want.t_ns, want.low)
                {
                    wrong.push(format!(
                        "table {t}: {} has the budget {b:?}, lib/levels has {want:?}",
                        r.name
                    ));
                }
            }
        }
        assert!(seen > 100, "only {seen} records matched a row");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The handles the layer service holds are counted by `layerd::handles`: 253 of the 256 its
    /// record allows. A change that adds a thread, a session or a table of handles raises the count
    /// there and fails here until the record is looked at (the architect asks it before #675).
    #[test]
    fn the_handles_of_the_layer_service_are_counted() {
        assert_eq!(layerd::handles::TOTAL, 253);
        let limit = init::table::pkg::LAYERD.handle_limit as usize;
        assert_eq!(limit, 256);
        assert!(layerd::handles::TOTAL <= limit);
    }
}
