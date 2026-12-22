// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ci-scope`: which jobs of `ci` a change needs.
//!
//! A request (the `pull_request` event of a branch that is not a merge batch) runs the groups its
//! changed paths can reach; the merge queue, the pushes to main and the merge batches run
//! everything (`--full`). The map from paths to groups is data (`GROUP_RULES`): the first rule
//! whose prefix starts a changed path decides that path, and a path that no rule names reaches
//! every group. The deliberate breaks of the probes (`BREAK_FAMILIES`) follow the same paths: a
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
    "host", "kernel", "guests-1", "guests-2", "guests-3", "guests-4", "budgets",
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
    "host", "kernel", "guests-1", "guests-2", "guests-3", "guests-4", "net", "budgets",
];
const ALL: &[&str] = &[EVERYTHING];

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
    ("xtask/", ALL),
    ("tools/", ALL),
    ("ports/", ALL),
    ("packages/", ALL),
    ("keys/", ALL),
    (".github/", ALL),
    (".cargo/", ALL),
    ("Cargo.toml", ALL),
    ("Cargo.lock", ALL),
    ("rust-toolchain.toml", ALL),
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
    if let Some((prefix, targets)) = GROUP_RULES.iter().find(|(p, _)| path.starts_with(p)) {
        return (prefix, targets);
    }
    if DOC_SUFFIXES.iter().any(|s| path.ends_with(s)) {
        return ("*.md", DOCS);
    }
    ("no rule", ALL)
}

/// The answer for a set of changed paths.
#[derive(Debug, PartialEq, Eq)]
pub struct Scope {
    /// The groups of the matrix, in the order of `ci::groups()`.
    pub groups: Vec<String>,
    /// The jobs of their own that run.
    pub extras: Vec<&'static str>,
    /// The families of breaks that run; `None`: all of them, and the probes of no family.
    pub families: Option<Vec<&'static str>>,
    /// What was skipped and why, for the log of the run.
    pub notes: Vec<String>,
}

/// Every group of the matrix.
fn all_groups() -> Vec<String> {
    super::ci::groups()
        .into_iter()
        .filter(|g| g != "build")
        .collect()
}

/// The scope of the changed `paths`; `full` ignores them (the merge queue, main, a merge batch).
#[cfg(test)]
pub fn scope(paths: &[String], full: bool) -> Scope {
    scoped(paths, full, false)
}

/// As `scope`, and with `groups_full` every group and job runs whatever the paths are, while the
/// breaks still follow them (the merge queue and the merge batches: every product probe, and the
/// breaks of the features the change can reach).
pub fn scoped(paths: &[String], full: bool, groups_full: bool) -> Scope {
    let everything = Scope {
        groups: all_groups(),
        extras: EXTRAS.to_vec(),
        families: None,
        notes: Vec::new(),
    };
    if full {
        return Scope {
            notes: vec!["full run: nothing is skipped".to_owned()],
            ..everything
        };
    }
    if paths.is_empty() {
        return Scope {
            notes: vec!["no changed path is known: nothing is skipped".to_owned()],
            ..everything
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
    if all {
        return Scope {
            notes,
            ..everything
        };
    }
    if groups_full {
        let narrowed = scoped(paths, false, false);
        return Scope {
            groups: everything.groups,
            extras: everything.extras,
            notes: narrowed
                .notes
                .into_iter()
                .filter(|n| n.contains("breaks of"))
                .collect(),
            families: narrowed.families,
        };
    }
    let wanted = |name: &str| targets.contains(&name);
    let groups: Vec<String> = all_groups().into_iter().filter(|g| wanted(g)).collect();
    let extras: Vec<&'static str> = EXTRAS.iter().copied().filter(|e| wanted(e)).collect();
    for group in all_groups() {
        if !groups.contains(&group) {
            notes.push(format!("skipped {group}: no changed path reaches it"));
        }
    }
    for extra in EXTRAS {
        if !extras.contains(&extra) {
            notes.push(format!("skipped {extra}: no changed path reaches it"));
        }
    }
    let families: Vec<&'static str> = if docs_only {
        Vec::new()
    } else {
        BREAK_FAMILIES
            .iter()
            .filter(|f| {
                paths
                    .iter()
                    .any(|p| f.paths.iter().any(|prefix| p.starts_with(prefix)))
            })
            .map(|f| f.name)
            .collect()
    };
    for f in BREAK_FAMILIES {
        if !families.contains(&f.name) {
            notes.push(format!(
                "skipped the breaks of {} ({}...): no changed path is one of its own",
                f.name,
                f.names.first().copied().unwrap_or("")
            ));
        }
    }
    Scope {
        groups,
        extras,
        families: Some(families),
        notes,
    }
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
    let usage =
        "usage: cargo xtask ci-scope [--full | --groups-full] [--base REV | --files PATH...]";
    let mut full = false;
    let mut groups_full = false;
    let mut base = None;
    let mut files: Option<Vec<String>> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--full" => full = true,
            "--groups-full" => groups_full = true,
            "--base" => base = Some(args.next().ok_or(usage)?.clone()),
            "--files" => files = Some(args.by_ref().cloned().collect()),
            _ => return Err(usage.to_owned()),
        }
    }
    let (paths, mut read_note) = match (files, base) {
        (Some(files), _) => (files, None),
        (None, Some(base)) if !full => match changed_since(&base) {
            Ok(paths) => (paths, None),
            Err(e) => (Vec::new(), Some(format!("{e}: running everything"))),
        },
        _ => (Vec::new(), None),
    };
    let mut scope = scoped(&paths, full, groups_full);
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
        "groups={groups_json}\ndoom_probe={}\nnginx_probe={}\npkg={}\nbreaks={breaks}\n",
        flag("doom-probe"),
        flag("nginx-probe"),
        flag("pkg"),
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
            "### ci scope\n```\ngroups: {}\njobs of their own: {}\nbreaks: {breaks}\n{}\n```",
            scope.groups.join(", "),
            scope.extras.join(", "),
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

    #[test]
    fn a_full_run_is_every_group_and_every_job_and_every_break() {
        let s = scope(&paths(&["docs/debugging.md"]), true);
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.extras, EXTRAS);
        assert_eq!(s.families, None);
    }

    #[test]
    fn the_whole_list_of_groups_is_the_list_of_ci() {
        let all = all_groups();
        assert!(all.contains(&"host".to_owned()) && !all.contains(&"build".to_owned()));
        assert_eq!(all.len(), super::super::ci::groups().len() - 1);
    }

    #[test]
    fn the_kernel_the_abi_init_and_the_build_reach_everything() {
        for path in [
            "kernel/src/main.rs",
            "kcore/src/lib.rs",
            "lib/abi/src/lib.rs",
            "services/init/src/main.rs",
            "lib/rt/src/lib.rs",
            "xtask/src/ci.rs",
            "tools/build-relibc.py",
            "ports/openwf/x",
            "Cargo.lock",
            ".github/workflows/ci.yml",
            "something/new.txt",
        ] {
            let s = scope(&paths(&[path]), false);
            assert_eq!(s.groups, all_groups(), "{path}");
            assert_eq!(s.extras, EXTRAS, "{path}");
            assert_eq!(s.families, None, "{path}");
        }
    }

    #[test]
    fn a_change_of_documents_runs_the_host_group_only() {
        let s = scope(
            &paths(&["docs/debugging.md", "README.md", "tests/x/NOTES.md"]),
            false,
        );
        assert_eq!(s.groups, ["host"]);
        assert!(s.extras.is_empty());
        assert_eq!(s.families, Some(Vec::new()));
        assert!(
            s.notes
                .iter()
                .any(|n| n == "skipped kernel: no changed path reaches it")
        );
    }

    #[test]
    fn a_single_service_runs_its_groups_and_the_smoke_boots() {
        let s = scope(&paths(&["services/netd/src/lib.rs"]), false);
        assert_eq!(s.groups, ["host", "kernel", "net", "budgets"]);
        assert_eq!(s.extras, ["nginx-probe"]);
        assert_eq!(s.families, Some(vec!["budgets", "net"]));
        let s = scope(&paths(&["services/clock/src/lib.rs"]), false);
        assert!(s.groups.contains(&"kernel".to_owned()));
        assert!(!s.groups.contains(&"os-test".to_owned()));
        assert!(s.extras.is_empty());
    }

    #[test]
    fn the_union_of_the_paths_decides_and_one_wide_path_is_everything() {
        let s = scope(&paths(&["docs/x.md", "services/pkgd/src/lib.rs"]), false);
        assert_eq!(s.groups, ["host", "kernel", "net"]);
        assert_eq!(s.extras, ["pkg"]);
        let s = scope(
            &paths(&["docs/x.md", "services/pkgd/src/lib.rs", "kcore/src/x.rs"]),
            false,
        );
        assert_eq!(s.groups, all_groups());
    }

    #[test]
    fn no_known_path_runs_everything() {
        let s = scope(&[], false);
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.families, None);
    }

    #[test]
    fn every_target_of_a_rule_is_a_group_or_a_job() {
        let known = all_groups();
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
        let s = scope(&paths(&["services/layerd/src/lib.rs"]), false);
        let list = s.families.unwrap().join(",");
        assert!(wanted("layer-steps break slots", &list));
        assert!(!wanted("pc-breaks", &list));
    }
}
