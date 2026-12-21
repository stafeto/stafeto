// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ci-scope`: which jobs of `ci` a change needs.
//!
//! A pull request is a short tier and the merge batch is the only full gate. The short tier runs
//! the host group, the kernel boots, a small smoke of guests (`ci::SMOKE`), the groups its changed
//! paths can reach and the probes its diff adds or edits; a change of the kernel, kcore, the ABI,
//! init or the relibc pin runs every group once; a label `full-ci` and a draft change this
//! (`--groups-full`, `--draft`). The merge queue, the merge batches and the release branches run
//! every group (`--groups-full`, `--full`). The map from paths to groups is data (`GROUP_RULES`):
//! the first rule whose prefix starts a changed path decides that path, and a path that no rule
//! names reaches every group. The deliberate breaks of the probes (`BREAK_FAMILIES`) follow the same paths: a
//! family runs when a changed path is one of its own or a path that reaches every group.
//!
//! The job `build` runs this command and hands the answer to the jobs that follow: the groups as
//! a JSON list for the matrix, one flag for each of the jobs of their own, and the families of
//! breaks (`CI_BREAK_FAMILIES`, read by `ci.rs`).

use std::io::Write;
use std::process::Command;

/// Every job of a request that a rule can name, besides `build`: the groups of `ci` and the jobs
/// of their own.
const EXTRAS: [&str; 3] = ["doom-probe", "nginx-probe", "pkg"];

/// The word that a rule uses for every group and job.
const EVERYTHING: &str = "*";

/// The groups that a change in a service reaches: the host tests, the boots of the kernel (the
/// smoke test of every image), the guest probes and the budgets.
const SERVICE: &[&str] = &[
    "host", "kernel", "guests-1", "guests-2", "guests-3", "guests-4", "guests-5", "guests-6",
    "budgets",
];

const DOCS: &[&str] = &["host"];
const NET: &[&str] = &["host", "kernel", "net", "budgets", "nginx-probe"];
const PKG: &[&str] = &["host", "kernel", "net", "pkg"];
const GRAPHICS: &[&str] = &[
    "host",
    "kernel",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "budgets",
    "doom-probe",
];
const DATA: &[&str] = &[
    "host", "kernel", "guests-1", "guests-2", "guests-3", "guests-4", "guests-5", "guests-6",
    "net", "budgets",
];
const TOOLING: &[&str] = &["host", "kernel"];
const ALL: &[&str] = &[EVERYTHING];

/// The paths that reach every deliberate break, whatever groups they reach: the probes and the
/// workflow are what the breaks check.
const WIDE_BREAKS: &[&str] = &["xtask/", "tools/", ".github/"];

/// The guest groups of the short tier's smoke job.
const SMOKE: &str = "smoke";

/// The groups in the order the matrix starts them: the longest first (a group that starts last
/// ends last). By the times of 21 December: net, the guest groups, budgets, then the short ones.
const START_ORDER: &[&str] = &[
    "net",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "guests-5",
    "guests-6",
    "budgets",
    "open-posix-1",
    "open-posix-2",
    "open-posix-3",
    "os-test",
    "kernel",
    "smoke",
    "host",
];

/// The rules, most specific first: the start of a path, the groups it reaches. A path that no
/// rule names reaches everything. The rows that name `ALL` stay in the table so that no broader
/// row above them can narrow what they hold (a host test checks it).
const GROUP_RULES: &[(&str, &[&str])] = &[
    // Everything that every guest runs on, builds with or is judged by.
    ("kernel/", ALL),
    ("kcore/", ALL),
    ("karch/", ALL),
    ("kboot/", ALL),
    ("boot/", ALL),
    ("lib/abi/", ALL),
    ("lib/rt/", ALL),
    ("services/init/", ALL),
    ("proto/init/", ALL),
    // The pin of relibc, which every guest links.
    ("tools/build-relibc", ALL),
    ("tools/relibc", ALL),
    ("ports/", ALL),
    ("keys/", ALL),
    (".github/", ALL),
    (".cargo/", ALL),
    // A new crate or a bump of one is judged by the host tests and the kernel boots; the batch
    // builds every group on the new lock file.
    ("Cargo.toml", TOOLING),
    ("Cargo.lock", TOOLING),
    ("rust-toolchain.toml", ALL),
    // The tools of the host: the host tests and the kernel boots judge them, and the probes the
    // diff adds or edits run beside the smoke (`probes_of`); the batch runs the rest.
    ("xtask/", TOOLING),
    ("tools/", TOOLING),
    // Documents: the host tests read them (the figures, the links, the commands).
    ("docs/", DOCS),
    ("notes/", DOCS),
    ("README.md", DOCS),
    ("SECURITY.md", DOCS),
    ("LICENSE", DOCS),
    // One service and its protocol, library and tests.
    ("services/netd/", NET),
    ("proto/net/", NET),
    ("lib/virtio-net/", NET),
    ("tests/net-probe/", NET),
    ("services/pkgd/", PKG),
    ("proto/pkg/", PKG),
    ("lib/pkgfmt/", PKG),
    ("apps/pkg/", PKG),
    ("tests/pkg-slot/", PKG),
    ("services/compositor/", GRAPHICS),
    ("services/virtio-gpu/", GRAPHICS),
    ("services/virtio-input/", GRAPHICS),
    ("proto/comp/", GRAPHICS),
    ("proto/gpu/", GRAPHICS),
    ("proto/input/", GRAPHICS),
    ("lib/comp-client/", GRAPHICS),
    ("lib/wfc/", GRAPHICS),
    ("lib/wfd/", GRAPHICS),
    ("lib/pixman/", GRAPHICS),
    ("lib/rawframe/", GRAPHICS),
    ("apps/desk/", GRAPHICS),
    ("apps/gles", GRAPHICS),
    ("apps/lvgl-demo/", GRAPHICS),
    ("apps/wfc-demo/", GRAPHICS),
    ("apps/wfd-demo/", GRAPHICS),
    ("apps/wm/", GRAPHICS),
    ("services/datafs/", DATA),
    ("services/datakey/", DATA),
    ("services/nvme/", DATA),
    ("services/virtio-blk/", DATA),
    ("services/mem-blk/", DATA),
    ("services/ramfs/", DATA),
    ("services/layerd/", DATA),
    ("lib/datafs/", DATA),
    ("lib/nvme/", DATA),
    ("proto/data/", DATA),
    ("proto/blk/", DATA),
    ("proto/layer/", DATA),
    ("apps/layer/", DATA),
    // The sources of the probes, the pinned lists and the fuzz targets: the host tests and the
    // kernel boots judge them, and the probes of the diff run in the smoke job.
    ("tests/", TOOLING),
    ("fuzz/", TOOLING),
    // The recipes of the packages: the package probe and what links them.
    ("packages/", PKG),
    // The other services.
    ("services/", SERVICE),
];

/// Text files that no probe reads: a path that ends so reaches the host group only, wherever it is
/// (the host tests that read documents run there).
const DOC_SUFFIXES: &[&str] = &[".md"];

/// A family of deliberate breaks: the names of its probes start with one of `names`, and the family
/// runs when a changed path starts with one of `paths` (or reaches every group).
struct Family {
    name: &'static str,
    names: &'static [&'static str],
    paths: &'static [&'static str],
}

const BREAK_FAMILIES: &[Family] = &[
    Family {
        name: "budgets",
        names: &["budget-breaks"],
        paths: &[
            "services/",
            "proto/",
            "lib/",
            "tests/service-budget/",
            "tests/budget-hog/",
        ],
    },
    Family {
        name: "layer",
        names: &["layer-"],
        paths: &[
            "services/layerd/",
            "services/datafs/",
            "services/ramfs/",
            "apps/layer/",
            "proto/layer/",
            "proto/fs/",
            "lib/posix-fs/",
            "lib/datafs/",
            "tests/layer-",
            "tests/ramfs",
        ],
    },
    Family {
        name: "data",
        names: &["data-", "random restart", "store-"],
        paths: &[
            "services/datafs/",
            "services/datakey/",
            "services/virtio-blk/",
            "services/mem-blk/",
            "lib/datafs/",
            "proto/data/",
            "proto/blk/",
            "tests/data-",
            "tests/store-probe/",
        ],
    },
    Family {
        name: "net",
        names: &[
            "net-otel-live",
            "late-connect",
            "nginx-probe cache",
            "never-policy",
        ],
        paths: &[
            "services/netd/",
            "services/traced/",
            "proto/net/",
            "lib/virtio-net/",
            "lib/otlp/",
            "lib/trace/",
            "tests/net-probe/",
        ],
    },
    Family {
        name: "pkg",
        names: &["pkg-slot"],
        paths: &[
            "services/pkgd/",
            "proto/pkg/",
            "lib/pkgfmt/",
            "apps/pkg/",
            "tests/pkg-slot/",
        ],
    },
    Family {
        name: "posix",
        names: &["posix-"],
        paths: &[
            "lib/posix-",
            "services/process/",
            "services/pipe/",
            "services/loader/",
            "proto/process/",
            "proto/pipe/",
            "tests/posix-",
        ],
    },
    Family {
        name: "storage-boot",
        names: &["nvme-persist", "efi breaks", "its breaks"],
        paths: &[
            "services/nvme/",
            "lib/nvme/",
            "lib/pci/",
            "lib/ena/",
            "lib/virtio-pci/",
        ],
    },
    Family {
        name: "graphics",
        names: &["comp-probe", "wl-pair"],
        paths: &[
            "services/compositor/",
            "proto/comp/",
            "lib/comp-client/",
            "apps/wm/",
            "apps/desk/",
            "tests/comp-probe/",
            "tests/wl-",
        ],
    },
    Family {
        name: "counter",
        names: &["pc-"],
        paths: &["lib/pcfold/", "tests/pc-"],
    },
    Family {
        name: "entropy",
        names: &["random breaks", "seed breaks"],
        paths: &[
            "services/entropy/",
            "services/virtio-rng/",
            "proto/entropy/",
            "lib/posix-random/",
        ],
    },
    Family {
        name: "console",
        names: &["console strip", "power button"],
        paths: &[
            "services/uart/",
            "services/power/",
            "services/virtio-console/",
            "lib/console-line/",
            "proto/uart/",
        ],
    },
];

/// The family of the break probe `name`, or `None` for a probe no family names: it runs whenever
/// a path other than a document changed.
fn family_of(name: &str) -> Option<&'static Family> {
    BREAK_FAMILIES
        .iter()
        .find(|f| f.names.iter().any(|p| name.starts_with(p)))
}

/// The groups or jobs a changed path reaches, with the label of the rule that decided it.
fn reach(path: &str) -> (&'static str, &'static [&'static str]) {
    if DOC_SUFFIXES.iter().any(|s| path.ends_with(s)) {
        return ("*.md", DOCS);
    }
    if let Some((prefix, targets)) = GROUP_RULES.iter().find(|(p, _)| path.starts_with(p)) {
        return (prefix, targets);
    }
    ("no rule", ALL)
}

/// The answer for a set of changed paths.
#[derive(Debug, PartialEq, Eq)]
pub struct Scope {
    /// The tier, for the summary of the run.
    pub tier: &'static str,
    /// The groups of the matrix, the longest first.
    pub groups: Vec<String>,
    /// The jobs of their own that run.
    pub extras: Vec<&'static str>,
    /// The probes that the diff adds or edits and no group of the run holds: the smoke job runs
    /// them.
    pub smoke_probes: Vec<String>,
    /// The families of breaks that run; `None`: all of them, and the probes of no family.
    pub families: Option<Vec<&'static str>>,
    /// What was skipped and why, for the log of the run.
    pub notes: Vec<String>,
}

/// What the event asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every group, every job and every break (the nightly run, a release branch).
    Everything,
    /// Every group and job, the breaks by the paths (the merge queue, a merge batch, a request
    /// with the label `full-ci`).
    GroupsFull,
    /// The short tier of a pull request.
    Short,
    /// A draft: the host group only.
    Draft,
}

/// Every group of a full run, the longest first.
fn all_groups() -> Vec<String> {
    let mut all: Vec<String> = super::ci::groups()
        .into_iter()
        .filter(|g| g != "build" && g != SMOKE)
        .collect();
    all.sort_by_key(|g| START_ORDER.iter().position(|o| o == g).unwrap_or(0));
    all
}

/// The probes that a changed path adds or edits, with their groups: `xtask/src/<name>.rs` is the
/// probe `<name>` (underscores as hyphens) and the probes that start with it, and
/// `tests/<dir>/...` the probes that start with `<dir>`. `known` is every probe of a request with
/// its group.
pub fn probes_of(paths: &[String], known: &[(String, String)]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for path in paths {
        let key = if let Some(file) = path.strip_prefix("xtask/src/") {
            file.strip_suffix(".rs").map(|stem| stem.replace('_', "-"))
        } else if let Some(rest) = path.strip_prefix("tests/") {
            rest.split('/').next().map(str::to_owned)
        } else {
            None
        };
        let Some(key) = key.filter(|k| !k.is_empty()) else {
            continue;
        };
        for (name, group) in known {
            let hit = name == &key
                || name.starts_with(&format!("{key} "))
                || name.starts_with(&format!("{key}-"));
            if hit && !found.iter().any(|(n, _)| n == name) {
                found.push((name.clone(), group.clone()));
            }
        }
    }
    found
}

/// The scope of a change: `mode` is what the event asks for, `paths` are the changed paths and
/// `known` the probes of a request with their groups.
pub fn plan(paths: &[String], mode: Mode, known: &[(String, String)]) -> Scope {
    let everything = |tier: &'static str, notes: Vec<String>| Scope {
        tier,
        groups: all_groups(),
        extras: EXTRAS.to_vec(),
        smoke_probes: Vec::new(),
        families: None,
        notes,
    };
    if mode == Mode::Everything {
        return everything("full", vec!["full run: nothing is skipped".to_owned()]);
    }
    if paths.is_empty() && mode != Mode::Draft {
        return everything(
            "full",
            vec!["no changed path is known: nothing is skipped".to_owned()],
        );
    }
    if mode == Mode::Draft {
        return Scope {
            tier: "draft",
            groups: vec!["host".to_owned()],
            extras: Vec::new(),
            smoke_probes: Vec::new(),
            families: Some(Vec::new()),
            notes: vec!["a draft runs the host group only: mark it ready for review".to_owned()],
        };
    }
    let mut targets: Vec<&'static str> = Vec::new();
    let mut notes = Vec::new();
    let mut all = false;
    let mut docs_only = true;
    for path in paths {
        let (rule, reached) = reach(path);
        if reached != DOCS {
            docs_only = false;
        }
        if reached == ALL {
            all = true;
            notes.push(format!("{path}: reaches every group ({rule})"));
        } else {
            for t in reached {
                if !targets.contains(t) {
                    targets.push(t);
                }
            }
        }
    }
    let wide = paths
        .iter()
        .any(|p| all_rule(p) || WIDE_BREAKS.iter().any(|w| p.starts_with(w)));
    let families: Option<Vec<&'static str>> = if wide {
        None
    } else if docs_only {
        Some(Vec::new())
    } else {
        Some(
            BREAK_FAMILIES
                .iter()
                .filter(|f| {
                    paths
                        .iter()
                        .any(|p| f.paths.iter().any(|prefix| p.starts_with(prefix)))
                })
                .map(|f| f.name)
                .collect(),
        )
    };
    if mode == Mode::GroupsFull {
        let mut notes: Vec<String> = Vec::new();
        for f in BREAK_FAMILIES {
            if families.as_ref().is_some_and(|l| !l.contains(&f.name)) {
                notes.push(format!(
                    "skipped the breaks of {} ({}...): no changed path is one of its own",
                    f.name,
                    f.names.first().copied().unwrap_or("")
                ));
            }
        }
        return Scope {
            families,
            ..everything("full (the gate)", notes)
        };
    }
    // The short tier of a pull request.
    if all {
        return Scope {
            families,
            ..everything("short, every group (the change reaches all of them)", notes)
        };
    }
    let mut wanted: Vec<&'static str> = vec!["host"];
    if !docs_only {
        wanted.extend(["kernel", SMOKE]);
    }
    for t in targets {
        if !wanted.contains(&t) {
            wanted.push(t);
        }
    }
    let groups: Vec<String> = all_groups()
        .into_iter()
        .chain(std::iter::once(SMOKE.to_owned()))
        .filter(|g| wanted.contains(&g.as_str()))
        .collect::<Vec<_>>();
    let mut groups = groups;
    groups.sort_by_key(|g| START_ORDER.iter().position(|o| o == g).unwrap_or(0));
    let extras: Vec<&'static str> = EXTRAS
        .iter()
        .copied()
        .filter(|e| wanted.contains(e))
        .collect();
    let mut smoke_probes = Vec::new();
    for (name, group) in probes_of(paths, known) {
        if groups.contains(&group) {
            notes.push(format!("probe {name}: its group {group} runs"));
        } else {
            notes.push(format!(
                "probe {name}: added to the smoke job (the diff touches it)"
            ));
            smoke_probes.push(name);
        }
    }
    if !smoke_probes.is_empty() && !groups.iter().any(|g| g == SMOKE) {
        groups.push(SMOKE.to_owned());
    }
    for group in all_groups() {
        if !groups.contains(&group) {
            notes.push(format!(
                "skipped {group}: the merge batch runs it, no changed path reaches it"
            ));
        }
    }
    for extra in EXTRAS {
        if !extras.contains(&extra) {
            notes.push(format!(
                "skipped {extra}: the merge batch runs it, no changed path reaches it"
            ));
        }
    }
    Scope {
        tier: "short",
        groups,
        extras,
        smoke_probes,
        families,
        notes,
    }
}

/// Whether the rule of a path reaches every group.
fn all_rule(path: &str) -> bool {
    reach(path).1 == ALL
}

/// Whether the break probe `name` runs under the families `CI_BREAK_FAMILIES` lists (`all` or no
/// value: every probe). A probe that is no break always runs, and so does a break of no family
/// unless the value is empty (a request of documents only runs no guest anyway).
pub fn break_runs(name: &str, families: Option<&str>) -> bool {
    let Some(list) = families.filter(|l| *l != "all") else {
        return true;
    };
    if !is_break_name(name) {
        return true;
    }
    match family_of(name) {
        Some(f) => list.split(',').any(|w| w == f.name),
        None => !list.is_empty(),
    }
}

/// The word `break` or `breaks` in a name (the rule of `ci.rs`).
fn is_break_name(name: &str) -> bool {
    name.split([' ', '-'])
        .any(|word| word == "break" || word == "breaks")
}

/// The paths changed from `base` to the checked-out commit.
fn changed_since(base: &str) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .args(["diff", "--name-only", base, "HEAD"])
        .output()
        .map_err(|e| format!("git diff: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git diff --name-only {base} HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect())
}

/// `cargo xtask ci-scope [--full | --groups-full] [--base REV | --files PATH...]`: prints the scope and, in
/// GitHub Actions, writes the outputs `groups`, `doom_probe`, `nginx_probe`, `pkg` and `breaks`.
/// A change that cannot be read (no base, a failed `git diff`) is a full run.
pub fn run(args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask ci-scope [--full | --groups-full | --draft] [--base REV | --files PATH...]";
    let mut mode = Mode::Short;
    let mut base = None;
    let mut files: Option<Vec<String>> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--full" => mode = Mode::Everything,
            "--groups-full" => mode = Mode::GroupsFull,
            "--draft" => mode = Mode::Draft,
            "--base" => base = Some(args.next().ok_or(usage)?.clone()),
            "--files" => files = Some(args.by_ref().cloned().collect()),
            _ => return Err(usage.to_owned()),
        }
    }
    let (paths, mut read_note) = match (files, base) {
        (Some(files), _) => (files, None),
        (None, Some(base)) if mode != Mode::Everything && mode != Mode::Draft => {
            match changed_since(&base) {
                Ok(paths) => (paths, None),
                Err(e) => (Vec::new(), Some(format!("{e}: running everything"))),
            }
        }
        _ => (Vec::new(), None),
    };
    let mut scope = plan(&paths, mode, &super::ci::probe_groups());
    if let Some(note) = read_note.take() {
        scope.notes.insert(0, note);
    }
    let breaks = scope
        .families
        .as_ref()
        .map_or_else(|| "all".to_owned(), |f| f.join(","));
    let groups_json = format!(
        "[{}]",
        scope
            .groups
            .iter()
            .map(|g| format!("\"{g}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    let gate = if scope.tier.starts_with("full") {
        "this run is the full gate"
    } else {
        "the merge batch is the gate and runs every group; this tier is a quick check"
    };
    println!("ci scope: tier {}: {gate}", scope.tier);
    println!("ci scope: {} changed paths", paths.len());
    println!("groups: {}", scope.groups.join(", "));
    println!("jobs of their own: {}", scope.extras.join(", "));
    println!("breaks: {breaks}");
    for note in &scope.notes {
        println!("{note}");
    }
    let flag = |name: &str| {
        if scope.extras.contains(&name) {
            "true"
        } else {
            "false"
        }
    };
    let outputs = format!(
        "groups={groups_json}\ndoom_probe={}\nnginx_probe={}\npkg={}\nbreaks={breaks}\nsmoke_probes={}\n",
        flag("doom-probe"),
        flag("nginx-probe"),
        flag("pkg"),
        scope.smoke_probes.join(","),
    );
    if let Some(path) = std::env::var_os("GITHUB_OUTPUT") {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("GITHUB_OUTPUT: {e}"))?;
        file.write_all(outputs.as_bytes())
            .map_err(|e| format!("GITHUB_OUTPUT: {e}"))?;
    }
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
    {
        let _ = writeln!(
            file,
            "### ci scope: tier {}\n```\n{gate}\ngroups: {}\njobs of their own: {}\nbreaks: {breaks}\nprobes of the diff in the smoke job: {}\n{}\n```",
            scope.tier,
            scope.groups.join(", "),
            scope.extras.join(", "),
            scope.smoke_probes.join(", "),
            scope.notes.join("\n")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn known() -> Vec<(String, String)> {
        super::super::ci::probe_groups()
    }

    fn short(list: &[&str]) -> Scope {
        plan(&paths(list), Mode::Short, &known())
    }

    #[test]
    fn a_full_run_is_every_group_and_every_job_and_every_break() {
        let s = plan(&paths(&["docs/debugging.md"]), Mode::Everything, &known());
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.extras, EXTRAS);
        assert_eq!(s.families, None);
    }

    #[test]
    fn the_matrix_starts_the_longest_groups_first() {
        let all = all_groups();
        assert_eq!(all.first().map(String::as_str), Some("net"));
        assert_eq!(all.last().map(String::as_str), Some("host"));
        let at = |g: &str| all.iter().position(|a| a == g).unwrap();
        assert!(at("guests-1") < at("budgets") && at("budgets") < at("os-test"));
        assert_eq!(
            all.len(),
            super::super::ci::groups().len() - 2,
            "build and smoke are not in it"
        );
        for g in &all {
            assert!(
                START_ORDER.contains(&g.as_str()),
                "{g} has no place in START_ORDER"
            );
        }
    }

    #[test]
    fn the_kernel_the_abi_init_and_the_relibc_pin_reach_everything_once() {
        for path in [
            "kernel/src/main.rs",
            "kcore/src/lib.rs",
            "lib/abi/src/lib.rs",
            "services/init/src/main.rs",
            "lib/rt/src/lib.rs",
            "tools/build-relibc.py",
            "ports/openwf/x",
            "rust-toolchain.toml",
            ".github/workflows/ci.yml",
            "something/new.txt",
        ] {
            let s = short(&[path]);
            assert_eq!(s.groups, all_groups(), "{path}");
            assert_eq!(s.extras, EXTRAS, "{path}");
        }
    }

    #[test]
    fn xtask_and_tools_alone_run_the_short_tier() {
        let s = short(&["xtask/src/main.rs", "tools/build-busybox.py", "Cargo.lock"]);
        assert_eq!(s.groups, ["kernel", "smoke", "host"]);
        assert!(s.extras.is_empty());
        assert_eq!(
            s.families, None,
            "the breaks check the tools and the probes"
        );
        assert_eq!(s.tier, "short");
    }

    #[test]
    fn a_change_of_documents_runs_the_host_group_only() {
        let s = short(&["docs/debugging.md", "README.md", "tests/x/NOTES.md"]);
        assert_eq!(s.groups, ["host"]);
        assert!(s.extras.is_empty());
        assert_eq!(s.families, Some(Vec::new()));
    }

    #[test]
    fn a_draft_runs_the_host_group_only_whatever_it_changes() {
        let s = plan(&paths(&["kernel/src/main.rs"]), Mode::Draft, &known());
        assert_eq!(s.groups, ["host"]);
        assert_eq!(s.tier, "draft");
        let s = plan(&[], Mode::Draft, &known());
        assert_eq!(s.groups, ["host"]);
    }

    #[test]
    fn a_single_service_runs_the_smoke_the_kernel_and_its_groups() {
        let s = short(&["services/netd/src/lib.rs"]);
        assert_eq!(s.groups, ["net", "budgets", "kernel", "smoke", "host"]);
        assert_eq!(s.extras, ["nginx-probe"]);
        let s = short(&["services/clock/src/lib.rs"]);
        assert!(
            s.groups.contains(&"guests-1".to_owned()) && s.groups.contains(&"smoke".to_owned())
        );
        assert!(!s.groups.contains(&"os-test".to_owned()));
    }

    #[test]
    fn the_union_of_the_paths_decides_and_one_wide_path_is_everything() {
        let s = short(&["docs/x.md", "services/pkgd/src/lib.rs"]);
        assert_eq!(s.groups, ["net", "kernel", "smoke", "host"]);
        assert_eq!(s.extras, ["pkg"]);
        let s = short(&["docs/x.md", "services/pkgd/src/lib.rs", "kcore/src/x.rs"]);
        assert_eq!(s.groups, all_groups());
    }

    #[test]
    fn a_probe_the_diff_touches_runs_in_the_smoke_job_unless_its_group_runs() {
        let known = vec![
            ("net-wget".to_owned(), "net".to_owned()),
            ("data-steps".to_owned(), "guests-3".to_owned()),
            ("data-posix".to_owned(), "guests-3".to_owned()),
        ];
        let p = paths(&[
            "xtask/src/data_posix.rs",
            "tests/net-wget/main.c",
            "tests/ci/full-run.txt",
        ]);
        let found = probes_of(&p, &known);
        assert_eq!(
            found,
            [
                ("data-posix".to_owned(), "guests-3".to_owned()),
                ("net-wget".to_owned(), "net".to_owned())
            ]
        );
        let s = plan(&p, Mode::Short, &known);
        assert_eq!(s.smoke_probes, ["data-posix", "net-wget"]);
        assert!(s.groups.contains(&"smoke".to_owned()));
        // `data-steps` has no hit: `data_posix` is not its prefix.
        assert!(!s.smoke_probes.contains(&"data-steps".to_owned()));
    }

    #[test]
    fn the_label_full_ci_and_the_batch_run_every_group_and_scope_the_breaks() {
        let s = plan(
            &paths(&["services/netd/src/lib.rs"]),
            Mode::GroupsFull,
            &known(),
        );
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.extras.len(), 3);
        assert!(s.families.is_some_and(|f| !f.contains(&"layer")));
        let tools = paths(&["xtask/src/ci.rs"]);
        assert_eq!(plan(&tools, Mode::GroupsFull, &known()).families, None);
    }

    #[test]
    fn no_known_path_runs_everything() {
        let s = plan(&[], Mode::Short, &known());
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.families, None);
    }

    #[test]
    fn every_target_of_a_rule_is_a_group_or_a_job() {
        let mut known = all_groups();
        known.push(SMOKE.to_owned());
        for (prefix, targets) in GROUP_RULES {
            for t in *targets {
                assert!(
                    *t == EVERYTHING || known.iter().any(|g| g == t) || EXTRAS.contains(t),
                    "{prefix}: {t} is no group"
                );
            }
        }
    }

    #[test]
    fn a_broader_rule_never_hides_a_row_that_reaches_everything() {
        for (i, (prefix, targets)) in GROUP_RULES.iter().enumerate() {
            if *targets != ALL {
                continue;
            }
            for (earlier, t) in &GROUP_RULES[..i] {
                assert!(
                    !prefix.starts_with(earlier) || *t == ALL,
                    "{earlier} above {prefix} narrows it"
                );
            }
        }
    }

    #[test]
    fn the_breaks_follow_their_paths() {
        let wanted = |name: &str, list: &str| break_runs(name, Some(list));
        assert!(wanted("layer-posix copy breaks", "layer"));
        assert!(!wanted("layer-posix copy breaks", "net,data"));
        assert!(wanted("pc-breaks", "all"));
        assert!(
            wanted("net-curl", "layer"),
            "a probe that is no break always runs"
        );
        assert!(break_runs("pc-breaks", None));
        assert!(!wanted("pc-breaks", ""));
        let s = plan(
            &paths(&["services/layerd/src/lib.rs"]),
            Mode::GroupsFull,
            &known(),
        );
        let list = s.families.unwrap().join(",");
        assert!(wanted("layer-steps break slots", &list));
        assert!(!wanted("pc-breaks", &list));
    }

    /// The job time of the groups in seconds: the run 50876592222 of a merge batch on 21 December
    /// (all green), with the four guest groups divided into the six there are now, and the smoke
    /// job at the weights of its probes and a setup of 230 s.
    fn seconds(job: &str) -> u32 {
        match job {
            "host" => 1030,
            "kernel" => 1180,
            "os-test" => 1079,
            "open-posix-1" => 500,
            "open-posix-2" => 676,
            "open-posix-3" => 804,
            "net" => 2215,
            "budgets" => 1823,
            "pkg" => 1245,
            "doom-probe" => 241,
            "nginx-probe" => 487,
            "smoke" => 230 + 109 + 316 + 90,
            g if g.starts_with("guests-") => (2594 + 2299 + 1658 + 2048) / 6,
            other => panic!("{other}"),
        }
    }

    const BUILD: u32 = 284;

    fn cost(scope: &Scope) -> u32 {
        BUILD
            + scope.groups.iter().map(|g| seconds(g)).sum::<u32>()
            + scope.extras.iter().map(|e| seconds(e)).sum::<u32>()
    }

    /// The rule of the first version of the scope (a request ran the groups its paths reach, and
    /// the tools, the build files and the workflow reached everything).
    fn first_rule_cost(paths: &[String]) -> u32 {
        let tooling = paths.iter().any(|p| {
            p.starts_with("xtask/")
                || p.starts_with("tools/")
                || p.starts_with("Cargo.")
                || p.starts_with(".github/")
        });
        let s = plan(paths, Mode::Short, &[]);
        if tooling || s.tier != "short" {
            return cost(&plan(paths, Mode::Everything, &[]));
        }
        cost(&Scope {
            groups: s.groups.into_iter().filter(|g| g != SMOKE).collect(),
            ..s
        })
    }

    /// The merged pull requests of 21 December (`xtask/ci-scope-fixtures.txt`: number and path
    /// of every file) under the rule before the scope (every request ran everything), the first
    /// rule of the scope and the short tier.
    #[test]
    fn the_merged_requests_of_21_december_cost_less_under_the_short_tier() {
        let mut prs: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
        for line in include_str!("../ci-scope-fixtures.txt").lines() {
            let (n, path) = line.split_once(' ').unwrap();
            prs.entry(n.parse().unwrap())
                .or_default()
                .push(path.to_owned());
        }
        assert!(prs.len() >= 25);
        let known = known();
        let full = cost(&plan(&[], Mode::Everything, &known));
        let (mut before, mut first, mut tiers) = (0, 0, 0);
        for (n, paths) in &prs {
            let s = plan(paths, Mode::Short, &known);
            let c = cost(&s);
            println!(
                "#{n}: {} files, tier {}: {:.1} h ({})",
                paths.len(),
                s.tier,
                f64::from(c) / 3600.0,
                s.groups.join(" ")
            );
            assert!(c <= full + seconds("smoke"), "#{n}");
            before += full;
            first += first_rule_cost(paths);
            tiers += c;
        }
        let h = |s: u32| f64::from(s) / 3600.0;
        println!(
            "{} requests: every group {:.1} h, first rule {:.1} h, short tier {:.1} h of job time",
            prs.len(),
            h(before),
            h(first),
            h(tiers)
        );
        assert!(tiers < first && first < before);
    }
}
