// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Save each successful job with `gh api --allow-escape-sequences
//! repos/stafeto/stafeto/actions/jobs/ID/logs > DIR/ID.log`.
//! `cargo xtask ci-weights DIR` reads the saved logs without network access.

use std::collections::BTreeMap;
use std::fs;

use super::{GUEST_GROUPS, WEIGHTS, all_boot_names, seconds_with, split_with, weight};

type Samples = BTreeMap<String, Vec<f64>>;

fn collect(log: &str, samples: &mut Samples) {
    for line in log.lines() {
        let Some((prefix, row)) = line.split_once("== ok: ") else {
            continue;
        };
        if !prefix.is_empty() && !prefix.trim_end().ends_with('Z') {
            continue;
        }
        let Some((name, time)) = row.rsplit_once(" (") else {
            continue;
        };
        if let Some((seconds, _)) = time.split_once(" s)")
            && let Ok(s) = seconds.parse::<f64>()
            // A line of 0.0 s names a part that did nothing: it is no time of the unit.
            && (0.05..=86400.0).contains(&s)
            && let Some(values) = samples.get_mut(name)
        {
            values.push(s);
        }
    }
}

fn stats(values: &mut [f64]) -> (u32, f64) {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    let median = (values[(n - 1) / 2] + values[n / 2]) / 2.0;
    ((median.round() as u32).max(1), values[n - 1])
}

fn report(label: &str, names: &[String], w: impl Fn(&str) -> u32 + Copy) {
    let split = split_with(names, w);
    let mut groups = vec![
        ("kernel".to_owned(), split.kernel),
        ("budgets".to_owned(), split.budgets),
    ];
    groups.extend(super::networks(&split.net, w));
    groups.extend(
        split
            .guests
            .into_iter()
            .enumerate()
            .map(|(i, g)| (super::guest_name(i), g)),
    );
    let mut longest = (0, String::new());
    let mut guest = longest.clone();
    for (group, probes) in groups {
        let jobs = if group == "budgets" { 1 } else { 2 };
        let seconds = seconds_with(&probes, jobs, w).iter().sum::<u32>();
        println!("{label} {group}: {seconds} s: {}", probes.join(", "));
        if group.starts_with("guests-") {
            guest = guest.max((seconds, group.clone()));
        }
        longest = longest.max((seconds, group));
    }
    println!("{label} longest: {} {} s", longest.1, longest.0);
    println!("{label} longest guest: {} {} s", guest.1, guest.0);
}

fn rewrite(source: &str, mut updates: BTreeMap<String, u32>) -> Result<String, String> {
    let (head, table) = source
        .split_once("const WEIGHTS: &[(&str, u32)] = &[\n")
        .ok_or("missing WEIGHTS")?;
    let (rows, tail) = table.split_once("\n];").ok_or("unterminated WEIGHTS")?;
    let mut text = format!("{head}const WEIGHTS: &[(&str, u32)] = &[\n");
    for line in rows.lines() {
        if let Some((name, rest)) = line
            .trim_start()
            .strip_prefix("(\"")
            .and_then(|s| s.split_once("\", "))
            && let Some(seconds) = updates.remove(name)
        {
            let (_, comment) = rest.split_once("),").ok_or("unexpected weight row")?;
            text.push_str(&format!("    ({name:?}, {seconds}),{comment}\n"));
        } else {
            text.push_str(line);
            text.push('\n');
        }
    }
    for (name, seconds) in updates {
        if WEIGHTS.iter().any(|&(n, _)| n == name) {
            return Err(format!("unrecognized weight row: {name}"));
        }
        text.push_str(&format!("    ({name:?}, {seconds}),\n"));
    }
    Ok(format!("{text}];{tail}"))
}

/// The table of times with the median of `samples` in the row of each measured probe, and a row
/// for each that had none.
fn renew(table: &str, samples: &mut Samples) -> String {
    let mut measured: BTreeMap<&str, u32> = samples
        .iter_mut()
        .filter(|(_, times)| !times.is_empty())
        .map(|(name, times)| (name.as_str(), stats(times).0))
        .collect();
    let mut text = String::new();
    for line in table.lines() {
        match line
            .split_once('\t')
            .and_then(|(_, id)| measured.remove_entry(id))
        {
            Some((id, seconds)) => text.push_str(&format!("{seconds}\t{id}\n")),
            None => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    for (id, seconds) in measured {
        text.push_str(&format!("{seconds}\t{id}\n"));
    }
    text
}

fn read_run(dir: &std::path::Path, samples: &mut Samples) -> Result<(), String> {
    // Retries in one run contribute a single median to the cross-run sample.
    let mut run: Samples = samples.keys().cloned().map(|name| (name, vec![])).collect();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_file() {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            collect(&String::from_utf8_lossy(&bytes), &mut run);
        }
    }
    for (name, mut times) in run {
        if !times.is_empty() {
            times.sort_by(f64::total_cmp);
            let n = times.len();
            samples
                .entry(name)
                .or_default()
                .push((times[(n - 1) / 2] + times[n / 2]) / 2.0);
        }
    }
    Ok(())
}

pub fn run(args: &[String]) -> Result<(), String> {
    let (dir, write) = match args {
        [dir] => (dir, false),
        [dir, flag] if flag == "--write" => (dir, true),
        _ => return Err("usage: ci-weights DIR [--write]".into()),
    };
    let names = all_boot_names();
    let mut samples: Samples = names.iter().cloned().map(|n| (n, vec![])).collect();
    read_run(std::path::Path::new(dir), &mut samples)?;
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            read_run(&path, &mut samples)?;
        }
    }
    let mut updates = BTreeMap::new();
    for (name, times) in &mut samples {
        if times.is_empty() {
            continue;
        }
        let (median, slowest) = stats(times);
        let old = weight(name);
        if times.len() == 1 {
            println!("{name}: one sample {slowest:.1} s; keeping {old} s");
            continue;
        }
        let drift = if old.abs_diff(median) * 10 > old * 3 {
            " drift>30%"
        } else {
            ""
        };
        println!(
            "{name}: {old} -> {median} s, max {slowest:.1} s, n={}{}",
            times.len(),
            drift
        );
        updates.insert(name.clone(), median);
    }
    if samples.values().all(Vec::is_empty) {
        return Err("no successful probe timings found".into());
    }
    println!(
        "{} measured, {} retained; {GUEST_GROUPS} guest groups, layer-walk and two network groups",
        updates.len(),
        samples.len() - updates.len()
    );
    report("before", &names, weight);
    report("after", &names, |n| {
        updates.get(n).copied().unwrap_or_else(|| weight(n))
    });
    if write {
        let path = crate::root().join("xtask/src/ci.rs");
        let source = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if source != include_str!("ci.rs") {
            return Err("ci.rs changed; rebuild xtask first".into());
        }
        fs::write(path, rewrite(&source, updates)?).map_err(|e| e.to_string())?;
        // The table the shares are packed by takes every measured probe, one sample or more.
        let path = crate::root().join("tests/ci/job-times.tsv");
        let table = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        fs::write(path, renew(&table, &mut samples)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_takes_the_measured_times() {
        let mut samples = Samples::from([("a".into(), vec![7.0]), ("b c".into(), vec![2.0, 4.0])]);
        assert_eq!(
            renew("# head\n1\ta\n5\td\n", &mut samples),
            "# head\n7\ta\n5\td\n3\tb c\n"
        );
    }

    #[test]
    fn saved_log_counts_only_completed_known_probes() {
        let mut samples = Samples::from([
            ("posix-threads".into(), vec![]),
            ("layer-steps walk breaks".into(), vec![]),
        ]);
        collect(include_str!("../../tests/ci/ci-weights.log"), &mut samples);
        assert_eq!(samples.len(), 2);
        assert_eq!(stats(samples.get_mut("posix-threads").unwrap()), (10, 70.9));
        assert_eq!(
            stats(samples.get_mut("layer-steps walk breaks").unwrap()),
            (313, 525.7)
        );
    }

    #[test]
    fn repeated_timings_count_once_per_run() {
        let mut samples = Samples::from([("posix-threads".into(), vec![20.1])]);
        read_run(&crate::root().join("tests/ci"), &mut samples).unwrap();
        assert_eq!(samples["posix-threads"], [20.1, 10.1]);
        assert_eq!(stats(samples.get_mut("posix-threads").unwrap()), (15, 20.1));
    }

    #[test]
    fn update_preserves_unmeasured_rows_and_comments() {
        let source =
            "const WEIGHTS: &[(&str, u32)] = &[\n    (\"x\", 2), // keep\n    (\"y\", 4),\n];\n";
        let updates = BTreeMap::from([("x".to_owned(), 7)]);
        let result = rewrite(source, updates.clone()).unwrap();
        assert_eq!(result, source.replace("2), //", "7), //"));
        assert_eq!(rewrite(&result, updates).unwrap(), result);
    }
}
