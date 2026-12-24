// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask evidence [--check]`: the page `docs/evidence.md`, where each real-time claim of the
//! public documentation stands beside the probe that checks it, the deliberate break that shows the
//! probe can fail and the recorded numbers.
//!
//! The rows are the table of `evidence_claims`. A claim stands in the documentation as a marker,
//! an HTML comment `claim:ID[,ID...]`, and the page lists the file and the heading above each marker
//! (line numbers would make the page stale on every edit above a claim). `--check` fails when the
//! page differs from what the sources give, when a marker has no row or a row no marker, when the
//! command of a probe, the place that registers it or a break is gone, and when a number recorded
//! from a document is no longer in that document. It reads files alone: no build and no guest.
//! The numbers of the response-time analysis come from `rta::report` at each run.

use crate::evidence_claims::{CLAIMS, Claim, From, Record};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

const PAGE: &str = "docs/evidence.md";
/// The sources that dispatch the commands of `cargo xtask`.
const COMMANDS: &str = "xtask/src/main.rs";
const OPEN: &str = "<!-- claim:";

/// The files the generator reads: the tree of the repository, or a made-up one in a test.
pub(crate) trait Tree {
    fn read(&self, path: &str) -> Option<String>;
    /// The pages that may hold markers: `README.md` and every Markdown file under `docs/`.
    fn pages(&self) -> Vec<String>;
}

struct Repo<'a>(&'a Path);

impl Tree for Repo<'_> {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.0.join(path)).ok()
    }

    fn pages(&self) -> Vec<String> {
        let mut found = vec!["README.md".to_owned()];
        let mut dirs = vec!["docs".to_owned()];
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(self.0.join(&dir)) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = format!("{dir}/{}", entry.file_name().to_string_lossy());
                if entry.path().is_dir() {
                    dirs.push(path);
                } else if path.ends_with(".md") {
                    found.push(path);
                }
            }
        }
        found.sort();
        found
    }
}

/// Where a marker stands: the page and the heading above it.
type Place = (String, String);

/// The markers of every page by claim, and the markers that do not read.
fn markers(tree: &dyn Tree) -> (BTreeMap<String, BTreeSet<Place>>, Vec<String>) {
    let mut found = BTreeMap::<String, BTreeSet<Place>>::new();
    let mut errors = Vec::new();
    for page in tree.pages() {
        if page == PAGE {
            continue;
        }
        let Some(text) = tree.read(&page) else {
            errors.push(format!("{page}: cannot read"));
            continue;
        };
        let mut heading = String::new();
        let mut fenced = false;
        for (n, line) in text.lines().enumerate() {
            if line.starts_with("```") {
                fenced = !fenced;
            }
            if fenced {
                continue;
            }
            if line.starts_with('#') {
                heading = line.trim_start_matches('#').trim().to_owned();
                if let Some((head, _)) = heading.split_once("<!--") {
                    heading = head.trim().to_owned();
                }
            }
            let mut rest = line;
            while let Some((_, after)) = rest.split_once(OPEN) {
                let Some((ids, tail)) = after.split_once("-->") else {
                    errors.push(format!("{page}:{}: a claim marker with no end", n + 1));
                    break;
                };
                for id in ids.split(',').map(str::trim) {
                    found
                        .entry(id.to_owned())
                        .or_default()
                        .insert((page.clone(), heading.clone()));
                }
                rest = tail;
            }
        }
    }
    (found, errors)
}

/// The row of `role` in the generated block of the response-time analysis, by column name.
fn rta_row(rta: &str, role: &str) -> Option<BTreeMap<String, String>> {
    let block = rta.split_once("<!-- rta:start -->")?.1;
    let cells = |line: &str| {
        line.trim_matches('|')
            .split('|')
            .map(|c| c.trim().to_owned())
            .collect::<Vec<_>>()
    };
    let head = cells(block.lines().find(|l| l.starts_with("| Role "))?);
    let start = format!("| `{role}` |");
    let row = cells(block.lines().find(|l| l.starts_with(&start))?);
    (head.len() == row.len()).then(|| head.into_iter().zip(row).collect())
}

/// The value of an analysis row, in the words of the report.
fn rta_value(rta: &str, role: &str) -> Option<String> {
    let row = rta_row(rta, role)?;
    let get = |k: &str| row.get(k).cloned();
    Some(format!(
        "R (ns) {}, D (ns) {}: **{}**; burst (ns) {}: {}",
        get("R (ns)")?,
        get("D (ns)")?,
        get("Result")?,
        get("Burst (ns)")?,
        get("Burst result")?
    ))
}

/// The first word of a command `cargo xtask WORD ...`.
fn word(command: &str) -> Option<&str> {
    command.strip_prefix("cargo xtask ")?.split(' ').next()
}

/// Everything wrong with the rows against the tree: the page itself is compared apart.
fn faults(claims: &[Claim], tree: &dyn Tree, rta: &str) -> Vec<String> {
    let (found, mut errors) = markers(tree);
    let mut ids = BTreeSet::new();
    for claim in claims {
        if !ids.insert(claim.id) {
            errors.push(format!("{}: two rows", claim.id));
        }
        if !found.contains_key(claim.id) {
            errors.push(format!("{}: no marker in the documentation", claim.id));
        }
    }
    for (id, places) in &found {
        if !ids.contains(id.as_str()) {
            let pages: Vec<_> = places.iter().map(|p| p.0.as_str()).collect();
            errors.push(format!(
                "{id}: a marker in {} with no row",
                pages.join(", ")
            ));
        }
    }
    let holds = |path: &str, needle: &str| tree.read(path).is_some_and(|t| t.contains(needle));
    let commands = tree.read(COMMANDS).unwrap_or_default();
    let command_exists = |command: &str| {
        word(command).is_some_and(|w| {
            // `cargo test` rows name their crate by the anchor alone.
            commands.contains(&format!("Some(\"{w}\")"))
        }) || command.starts_with("cargo test ")
    };
    for claim in claims {
        let id = claim.id;
        for probe in claim.probes {
            if !command_exists(probe.command) {
                errors.push(format!("{id}: no command `{}`", probe.command));
            }
            let (path, needle) = probe.anchor;
            if !holds(path, needle) {
                errors.push(format!("{id}: the probe is gone: no `{needle}` in {path}"));
            }
        }
        for brk in claim.breaks {
            if !command_exists(brk.command) {
                errors.push(format!("{id}: no command `{}`", brk.command));
            }
            let declared = format!("{} = [", brk.feature);
            if !tree
                .read(brk.manifest)
                .is_some_and(|t| t.lines().any(|l| l.starts_with(&declared)))
            {
                errors.push(format!(
                    "{id}: the break is gone: no feature `{}` in {}",
                    brk.feature, brk.manifest
                ));
            }
            let (path, needle) = brk.used;
            if !holds(path, needle) {
                errors.push(format!(
                    "{id}: the break `{}` runs nowhere: no `{needle}` in {path}",
                    brk.feature
                ));
            }
        }
        for record in claim.records {
            match record.from {
                From::Doc(path, needle) if !holds(path, needle) => errors.push(format!(
                    "{id}: the recorded number is gone: no `{needle}` in {path}"
                )),
                From::Rta(role) if rta_value(rta, role).is_none() => {
                    errors.push(format!("{id}: the analysis has no row `{role}`"));
                }
                _ => {}
            }
        }
    }
    errors
}

fn issue(number: u32) -> String {
    format!("[#{number}](https://github.com/stafeto/stafeto/issues/{number})")
}

fn status(claim: &Claim) -> &'static str {
    if claim.failing.is_some() {
        return "**the probe fails**";
    }
    match (claim.probes.is_empty(), claim.breaks.is_empty()) {
        (true, true) => "**no evidence yet**",
        (true, false) => "break, no probe",
        (false, true) => "probe, no break",
        (false, false) => "probe and break",
    }
}

fn link(page: &str) -> String {
    match page.strip_prefix("docs/") {
        Some(inside) => format!("[{page}]({inside})"),
        None => format!("[{page}](../{page})"),
    }
}

fn record_row(out: &mut String, record: &Record, rta: &str) {
    let date = match record.from {
        From::Rta(_) => "each run",
        _ => record.date.unwrap_or("not recorded"),
    };
    let (value, source) = match record.from {
        From::Doc(path, _) => (record.value.to_owned(), link(path)),
        From::Run(command) => (record.value.to_owned(), format!("run of `{command}`")),
        From::Rta(role) => (
            rta_value(rta, role).unwrap_or_default(),
            "`cargo xtask rta`, computed for this page".to_owned(),
        ),
    };
    writeln!(
        out,
        "| {} | {value} | {} | {} | {source} |",
        record.what, date, record.machine
    )
    .unwrap();
}

/// The page from the rows and the tree.
fn render(claims: &[Claim], tree: &dyn Tree, rta: &str) -> String {
    let (found, _) = markers(tree);
    let mut out = String::from(
        "# Evidence for the real-time claims\n\n\
         Generated by `cargo xtask evidence` from the table in `xtask/src/evidence_claims.rs`; do not edit it by hand. \
         `cargo xtask evidence --check` fails when this page is stale, when a claim marker in the documentation has no row, \
         and when a named probe, break or recorded number is gone.\n\n\
         How to read it:\n\n\
         - A **probe** is the command that checks the claim. \"CI\" says CI runs it; \"by hand\" says nothing runs it unless a person does.\n\
         - A **break** is a deliberate defect behind a cargo feature that the probe or test must catch. It shows the check can fail.\n\
         - A number of an **emulator** (QEMU TCG, `-icount` counts instructions) compares versions of the system and is no bound of any hardware. \
         **Virtualized** numbers (HVF, a cloud instance) belong to that machine and that day. **Analysis** is computed, with its assumptions, and measures nothing.\n\
         - `not recorded` under date means the repository holds the number with no date.\n\
         - The page covers claims about time and priority in `README.md` and `docs/`. Release notes are history and protocol time limits (leases, heartbeats, start deadlines) are no claims of speed; neither is listed.\n\n",
    );
    let total = claims.len();
    let probes = claims.iter().filter(|c| !c.probes.is_empty()).count();
    let breaks = claims.iter().filter(|c| !c.breaks.is_empty()).count();
    let neither = claims
        .iter()
        .filter(|c| c.probes.is_empty() && c.breaks.is_empty())
        .count();
    let by_hand = claims
        .iter()
        .filter(|c| !c.probes.is_empty() && c.probes.iter().all(|p| !p.ci))
        .count();
    writeln!(
        out,
        "{total} claims: {probes} with a probe ({by_hand} of them with probes run by hand alone), {breaks} with a break, {neither} with no evidence yet.\n"
    )
    .unwrap();
    out.push_str("| Claim | Evidence |\n|---|---|\n");
    for c in claims {
        writeln!(out, "| [{}](#{}) | {} |", c.id, c.id, status(c)).unwrap();
    }
    for c in claims {
        writeln!(out, "\n## {}\n\n{}\n", c.id, c.claim).unwrap();
        let places: Vec<_> = found
            .get(c.id)
            .into_iter()
            .flatten()
            .map(|(page, heading)| format!("{}, \"{heading}\"", link(page)))
            .collect();
        writeln!(out, "- Claimed in: {}.", places.join("; ")).unwrap();
        if let Some(number) = c.failing {
            writeln!(out, "- **The probe fails at present**: {}.", issue(number)).unwrap();
        }
        if c.probes.is_empty() {
            out.push_str("- Probe: **no evidence yet**.\n");
        }
        for p in c.probes {
            let runs = if p.ci { "CI" } else { "by hand" };
            writeln!(out, "- Probe ({runs}): `{}`. {}", p.command, p.checks).unwrap();
        }
        if c.breaks.is_empty() {
            out.push_str("- Break: none.\n");
        }
        for b in c.breaks {
            writeln!(
                out,
                "- Break: `{}` (`{}`). {}",
                b.feature, b.command, b.caught
            )
            .unwrap();
        }
        if !c.note.is_empty() {
            writeln!(out, "- Limits: {}", c.note).unwrap();
        }
        if !c.records.is_empty() {
            out.push_str("\n| What | Number | Date | Machine | Source |\n|---|---|---|---|---|\n");
            for r in c.records {
                record_row(&mut out, r, rta);
            }
        }
    }
    out
}

/// The faults of the rows and of the page that the tree holds.
fn check(claims: &[Claim], tree: &dyn Tree, rta: &str) -> Vec<String> {
    let mut errors = faults(claims, tree, rta);
    if tree.read(PAGE).as_deref() != Some(render(claims, tree, rta).as_str()) {
        errors.push(format!("{PAGE} is stale: run `cargo xtask evidence`"));
    }
    errors
}

pub fn command(args: &[String]) -> Result<(), String> {
    let only_check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => return Err("usage: cargo xtask evidence [--check]".into()),
    };
    let root = crate::root();
    let tree = Repo(&root);
    let contracts = tree
        .read("docs/contracts.toml")
        .ok_or("evidence: cannot read docs/contracts.toml")?;
    let rta = crate::rta::report(&contracts)?;
    let errors = if only_check {
        check(CLAIMS, &tree, &rta)
    } else {
        faults(CLAIMS, &tree, &rta)
    };
    if !errors.is_empty() {
        return Err(format!("evidence:\n  {}", errors.join("\n  ")));
    }
    if !only_check {
        std::fs::write(root.join(PAGE), render(CLAIMS, &tree, &rta))
            .map_err(|e| format!("{PAGE}: {e}"))?;
    }
    println!(
        "evidence: {} claims, {PAGE} {}",
        CLAIMS.len(),
        if only_check { "is current" } else { "written" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_claims::{Break, Probe};

    struct Fake(BTreeMap<&'static str, String>);

    impl Tree for Fake {
        fn read(&self, path: &str) -> Option<String> {
            self.0.get(path).cloned()
        }

        fn pages(&self) -> Vec<String> {
            self.0
                .keys()
                .filter(|p| p.ends_with(".md"))
                .map(|p| (*p).to_owned())
                .collect()
        }
    }

    const RTA: &str = "<!-- rta:start -->\n\
        | Role | CPU | R (ns) | D (ns) | Slack (ns) | Result | Burst (ns) | Foreground (ns) | Burst result |\n\
        |---|---|---|---|---|---|---|---|---|\n\
        | `switch` | 0 | 1663560 | 1000000 | -663560 | miss | 273000 | 127000 | exhausts |\n\
        <!-- rta:end -->\n";

    const ROWS: &[Claim] = &[
        Claim {
            id: "held",
            claim: "A held claim.",
            probes: &[Probe {
                command: "cargo xtask held-probe",
                ci: true,
                checks: "Checks.",
                anchor: ("xtask/src/main.rs", "job(\"held-probe\""),
            }],
            breaks: &[Break {
                feature: "break-held",
                command: "cargo xtask held-probe",
                caught: "Caught.",
                manifest: "kernel/Cargo.toml",
                used: ("xtask/src/main.rs", "\"break-held\""),
            }],
            records: &[
                Record {
                    what: "longest",
                    value: "7 ticks",
                    date: Some("2026-01-02"),
                    machine: "a machine",
                    from: From::Doc("docs/a.md", "took 7 ticks"),
                },
                Record {
                    what: "analysis",
                    value: "",
                    date: None,
                    machine: "analysis",
                    from: From::Rta("switch"),
                },
            ],
            failing: None,
            note: "",
        },
        Claim {
            id: "bare",
            claim: "A claim with nothing behind it.",
            probes: &[],
            breaks: &[],
            records: &[],
            failing: None,
            note: "",
        },
    ];

    fn fake() -> Fake {
        let mut files = BTreeMap::new();
        files.insert(
            "README.md",
            "# Top\n\nFast. <!-- claim:held,bare -->\n".into(),
        );
        files.insert(
            "docs/a.md",
            "## A\n\nIt took 7 ticks. <!-- claim:held -->\n".into(),
        );
        files.insert(
            "xtask/src/main.rs",
            "Some(\"held-probe\") => x, job(\"held-probe\", y), \"break-held\"".into(),
        );
        files.insert("kernel/Cargo.toml", "[features]\nbreak-held = []\n".into());
        let mut tree = Fake(files);
        let page = render(ROWS, &tree, RTA);
        tree.0.insert(PAGE, page);
        tree
    }

    fn edit(path: &'static str, from: &str, to: &str) -> Vec<String> {
        let mut tree = fake();
        let text = tree.0[path].clone();
        assert!(text.contains(from), "{path} has no {from}");
        tree.0.insert(path, text.replace(from, to));
        check(ROWS, &tree, RTA)
    }

    fn has(errors: &[String], part: &str) {
        assert!(
            errors.iter().any(|e| e.contains(part)),
            "{part}: {errors:?}"
        );
    }

    #[test]
    fn a_tree_that_agrees_passes() {
        assert_eq!(check(ROWS, &fake(), RTA), Vec::<String>::new());
    }

    #[test]
    fn the_page_shows_evidence_and_its_absence() {
        let page = render(ROWS, &fake(), RTA);
        assert!(page.contains("2 claims: 1 with a probe (0 of them"));
        assert!(page.contains("1 with a break, 1 with no evidence yet."));
        assert!(page.contains("| [bare](#bare) | **no evidence yet** |"));
        assert!(page.contains("[README.md](../README.md), \"Top\"; [docs/a.md](a.md), \"A\"."));
        assert!(
            page.contains("| longest | 7 ticks | 2026-01-02 | a machine | [docs/a.md](a.md) |")
        );
        assert!(page.contains("R (ns) 1663560, D (ns) 1000000: **miss**"));
        assert!(page.contains("| each run | analysis |"));
    }

    #[test]
    fn a_probe_that_fails_is_shown_with_its_issue() {
        let mut row = ROWS[0];
        row.failing = Some(7);
        let page = render(&[row], &fake(), RTA);
        assert!(page.contains("| [held](#held) | **the probe fails** |"));
        assert!(page.contains("[#7](https://github.com/stafeto/stafeto/issues/7)"));
    }

    #[test]
    fn a_stale_page_fails() {
        has(&edit(PAGE, "A held claim.", "An old claim."), "is stale");
        let mut tree = fake();
        tree.0.remove(PAGE);
        has(&check(ROWS, &tree, RTA), "is stale");
        // A number of the analysis that moved.
        let moved = RTA.replace("1663560", "999");
        has(&check(ROWS, &fake(), &moved), "is stale");
    }

    #[test]
    fn a_marker_with_no_row_and_a_row_with_no_marker_fail() {
        has(
            &edit("docs/a.md", "claim:held", "claim:held,new"),
            "new: a marker in docs/a.md with no row",
        );
        has(&edit("README.md", "held,bare", "held"), "bare: no marker");
        has(&edit("docs/a.md", " -->", ""), "with no end");
    }

    #[test]
    fn a_probe_that_is_gone_fails() {
        has(
            &edit("xtask/src/main.rs", "Some(\"held-probe\")", "Some(\"x\")"),
            "no command `cargo xtask held-probe`",
        );
        has(
            &edit("xtask/src/main.rs", "job(\"held-probe\"", "job(\"other\""),
            "the probe is gone",
        );
    }

    #[test]
    fn a_break_that_is_gone_fails() {
        has(
            &edit("kernel/Cargo.toml", "break-held = []", "break-other = []"),
            "the break is gone",
        );
        has(
            &edit("xtask/src/main.rs", "\"break-held\"", "\"break-x\""),
            "runs nowhere",
        );
    }

    #[test]
    fn a_number_or_an_analysis_row_that_is_gone_fails() {
        has(
            &edit("docs/a.md", "took 7 ticks", "took 8 ticks"),
            "the recorded number is gone",
        );
        has(
            &check(ROWS, &fake(), &RTA.replace("`switch`", "`other`")),
            "no row `switch`",
        );
    }

    #[test]
    fn the_page_of_the_repository_is_current() {
        command(&["--check".to_owned()]).unwrap();
    }
}
