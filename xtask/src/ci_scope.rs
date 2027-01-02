// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask ci-scope`: which jobs of `ci` a change needs.
//!
//! A pull request is a short tier and the merge batch is the only full gate. The short tier runs
//! the host group, the kernel boots, a small smoke of guests (`ci::SMOKE`), the groups its changed
//! narrower paths reach and the probes its diff adds or edits. A wide change adds a sample
//! of images to the smoke job. A label `full-ci` and a draft change this
//! (`--groups-full`, `--draft`), and a job that is new in `tests/ci/full-run.txt` runs in every tier. The merge queue, the merge batches and the release branches run
//! every group (`--groups-full`, `--full`). The map from paths to groups is data (`GROUP_RULES`):
//! the first rule whose prefix starts a changed path decides that path, and a path that no rule
//! names reaches every group. The deliberate breaks of the probes (`BREAK_FAMILIES`) follow the same paths: a
//! family runs when a changed path is one of its own or a path that reaches every group.
//!
//! The job `build` runs this command and hands the answer to the jobs that follow: the matrix of
//! shares that the groups and jobs of the run are packed into (`ci_shares.rs`), and what each job
//! of the matrix packs them from again: `CI_AREAS`, the families of breaks (`CI_BREAK_FAMILIES`)
//! and the probes of the diff (`CI_SMOKE_PROBES`).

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
    "host",
    "kernel",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "guests-5",
    "guests-6",
    "guests-7",
    "guests-8",
    "layer-walk",
    "budgets",
];

const DOCS: &[&str] = &["host"];
const NET: &[&str] = &["host", "kernel", "net-1", "net-2", "budgets", "nginx-probe"];
const PKG: &[&str] = &["host", "kernel", "net-1", "net-2", "pkg"];
const GRAPHICS: &[&str] = &[
    "host",
    "kernel",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "guests-5",
    "guests-6",
    "guests-7",
    "guests-8",
    "budgets",
    "doom-probe",
];
const DATA: &[&str] = &[
    "host",
    "kernel",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "guests-5",
    "guests-6",
    "guests-7",
    "guests-8",
    "layer-walk",
    "net-1",
    "net-2",
    "budgets",
];
const TOOLING: &[&str] = &["host", "kernel"];
const ALL: &[&str] = &[EVERYTHING];

/// The paths that reach every deliberate break, whatever groups they reach: the probes and the
/// workflow are what the breaks check.
const WIDE_BREAKS: &[&str] = &["xtask/", "tools/", ".github/"];

/// The guest groups of the short tier's smoke job.
const SMOKE: &str = "smoke";

// The fixed smoke already runs posix-procs on RAM, net-try and data-posix.
const SAMPLE: [&str; 2] = ["layer-names-probe", "ash-dialog"];

/// The groups in the order the matrix starts them: the longest first (a group that starts last
/// ends last). By the times of 21 December: net, the guest groups, budgets, then the short ones.
const START_ORDER: &[&str] = &[
    "net-1",
    "net-2",
    "guests-1",
    "guests-2",
    "guests-3",
    "guests-4",
    "guests-5",
    "guests-6",
    "guests-7",
    "guests-8",
    "layer-walk",
    "budgets",
    "open-posix-1",
    "open-posix-2",
    "open-posix-3",
    "open-posix-4",
    "open-posix-5",
    "open-posix-6",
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
    ("apps/shell/", ALL),
    // The ABI of the series is pinned by these files; the other files of packages/ are the
    // recipes, which `World` reads.
    ("packages/abi.txt", ALL),
    ("packages/host.txt", ALL),
    ("packages/published-serial.txt", TOOLING),
    ("lib/posix-abi/", ALL),
    // No crate of the workspace links it (the graph says nothing), so it runs everything.
    ("lib/posix-signal-queue/", ALL),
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
    // The debugger: `apps/gdbstub` alone links the protocol, and the probe of the group `net`
    // runs them over SSH.
    ("lib/gdbproto/", NET),
    ("apps/gdbstub/", NET),
    ("tests/debug-target/", NET),
    // Documents: the host tests read them (the figures, the links, the commands).
    ("docs/", DOCS),
    ("notes/", DOCS),
    ("README.md", DOCS),
    ("SECURITY.md", DOCS),
    ("LICENSE", DOCS),
    // One service and its protocol, library and tests.
    ("services/netd/", NET),
    ("services/wgd/", NET),
    ("lib/vpn-userdata/", NET),
    ("lib/wg/", NET),
    ("proto/net/", NET),
    ("lib/virtio-net/", NET),
    ("tests/net-probe/", NET),
    ("tests/relay-probe/", NET),
    ("services/cwrelay/", NET),
    ("lib/otlp-metrics/", NET),
    ("services/pkgd/", PKG),
    ("proto/pkg/", PKG),
    ("lib/pkgfmt/", PKG),
    ("apps/pkg/", PKG),
    ("tests/pkg-slot/", PKG),
    ("services/compositor/", GRAPHICS),
    ("services/virtio-gpu/", GRAPHICS),
    ("services/virtio-input/", GRAPHICS),
    ("services/usb-input/", GRAPHICS),
    ("lib/usb/", GRAPHICS),
    ("lib/xhci/", GRAPHICS),
    ("tests/usb-input-probe/", GRAPHICS),
    ("proto/comp/", GRAPHICS),
    ("proto/gpu/", GRAPHICS),
    ("proto/input/", GRAPHICS),
    ("lib/input-focus/", GRAPHICS),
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
    ("services/sd-blk/", DATA),
    ("tests/sd-read/", DATA),
    ("services/virtio-blk/", DATA),
    ("services/mem-blk/", DATA),
    ("services/ramfs/", DATA),
    ("services/layerd/", DATA),
    ("lib/datafs/", DATA),
    ("lib/gpt/", DATA),
    ("lib/sd-window/", DATA),
    ("lib/sdhci/", DATA),
    ("lib/nvme/", DATA),
    ("proto/data/", DATA),
    ("proto/blk/", DATA),
    ("proto/layer/", DATA),
    ("apps/layer/", DATA),
    // The sources of the probes, the pinned lists and the fuzz targets: the host tests and the
    // kernel boots judge them, and the probes of the diff run in the smoke job.
    ("tests/", TOOLING),
    ("fuzz/", TOOLING),
    // The port and the protocol of the Bluetooth chip: no guest links them until their service
    // is there, and the host tests judge them.
    ("lib/bthci/", SERVICE),
    ("lib/uart16550/", SERVICE),
    // The protocol of the Wi-Fi chip: no guest links it until its service is there, and the
    // host tests judge it.
    ("lib/cyw/", TOOLING),
    // The other services: a service with no row runs everything until it gets one (a host test).
    ("services/clock/", SERVICE),
    ("services/entropy/", SERVICE),
    ("services/loader/", SERVICE),
    ("services/pipe/", SERVICE),
    ("services/power/", SERVICE),
    ("services/process/", SERVICE),
    ("services/traced/", SERVICE),
    ("services/tty/", SERVICE),
    ("services/uart/", SERVICE),
    ("services/screen/", SERVICE),
    ("lib/gpio-bank/", SERVICE),
    ("lib/radio-lines/", SERVICE),
    ("proto/radio/", SERVICE),
    ("services/radio-power/", SERVICE),
    ("services/bthci/", SERVICE),
    ("tests/radio-power-probe/", SERVICE),
    ("services/wlan/", SERVICE),
    ("services/gpio/", SERVICE),
    ("proto/gpio/", SERVICE),
    ("proto/v3d/", SERVICE),
    ("apps/gpio/", SERVICE),
    ("services/wdog/", SERVICE),
    ("services/rp1/", SERVICE),
    ("lib/gem-hw/", SERVICE),
    ("lib/v3d/", SERVICE),
    ("services/virtio-console/", SERVICE),
    ("services/virtio-rng/", SERVICE),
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
            "net-census",
            "net-census break",
            "net-census counted-early",
            "net-wgd",
            "wgd-burst",
            "wgd-burst break",
            "net-vpn-data a",
            "net-vpn-data b",
            "net-vpn-data break",
            "late-connect",
            "nginx-probe spread",
            "nginx-probe cache",
            "never-policy",
        ],
        paths: &[
            "services/netd/",
            "services/traced/",
            "services/cwrelay/",
            "services/wgd/",
            "proto/net/",
            "lib/virtio-net/",
            "lib/wg/",
            "lib/otlp/",
            "lib/otlp-metrics/",
            "lib/trace/",
            "tests/net-probe/",
            "tests/relay-probe/",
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

/// The groups or jobs a changed path reaches, with the label of what decided it.
struct Reach {
    rule: String,
    targets: Vec<&'static str>,
}

impl Reach {
    fn is_all(&self) -> bool {
        self.targets.contains(&EVERYTHING)
    }

    fn is_docs(&self) -> bool {
        self.targets == DOCS
    }
}

fn reach(path: &str, world: &World, known: &[(String, String)]) -> Reach {
    let fixed = |rule: &str, targets: &[&'static str]| Reach {
        rule: rule.to_owned(),
        targets: targets.to_vec(),
    };
    if DOC_SUFFIXES.iter().any(|s| path.ends_with(s)) {
        return fixed("*.md", DOCS);
    }
    if let Some((prefix, targets)) = GROUP_RULES.iter().find(|(p, _)| path.starts_with(p)) {
        // The script that builds a package reaches what the package reaches.
        if *prefix == "tools/"
            && let Some(derived) = world.package_reach(path)
        {
            return derived;
        }
        return fixed(prefix, targets);
    }
    world
        .derived(path, known)
        .unwrap_or_else(|| fixed("no rule", ALL))
}

/// The groups and jobs of the name of a group in a table, as the static text the rules hold.
fn static_name(name: &str) -> Option<&'static str> {
    START_ORDER
        .iter()
        .chain(EXTRAS.iter())
        .find(|g| **g == name)
        .copied()
}

/// What the manifests of the workspace and the recipes of the packages say about who builds with
/// what: the paths that no row of `GROUP_RULES` names reach the groups of whatever links them.
#[derive(Default)]
pub struct World {
    /// The directory of each member of the workspace and the directories of its path dependencies
    /// (the sections `dependencies` and `build-dependencies`, not the dev ones).
    deps: std::collections::BTreeMap<String, Vec<String>>,
    /// The recipes of `packages/`.
    packages: Vec<Package>,
}

struct Package {
    name: String,
    kind: String,
    image: String,
    needs: Vec<String>,
    depends: Vec<String>,
    build: String,
}

/// The quoted strings of the first `key = [...]` or `key = "..."` line of a text.
fn quoted(text: &str, key: &str) -> Vec<String> {
    let Some(line) = text
        .lines()
        .find(|l| l.trim_start().starts_with(&format!("{key} =")))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut rest = line.split_once('=').map_or("", |(_, v)| v);
    while let Some((_, after)) = rest.split_once('"') {
        let Some((word, tail)) = after.split_once('"') else {
            break;
        };
        out.push(word.to_owned());
        rest = tail;
    }
    out
}

/// `base` joined with a relative path with `..` parts, without the file system.
fn join(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

impl World {
    /// Reads the members of the workspace under `root` and the recipes of its packages. A file
    /// that cannot be read is left out, which makes the paths it would explain reach everything.
    pub fn read(root: &std::path::Path) -> World {
        let mut world = World::default();
        let members = std::fs::read_to_string(root.join("Cargo.toml")).unwrap_or_default();
        let members = quoted(&members, "members");
        for dir in members {
            let text =
                std::fs::read_to_string(root.join(&dir).join("Cargo.toml")).unwrap_or_default();
            let mut in_deps = false;
            let mut found = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with('[') {
                    in_deps = line.contains("dependencies") && !line.contains("dev-dependencies");
                } else if in_deps
                    && let Some((_, after)) = line.split_once("path = \"")
                    && let Some((rel, _)) = after.split_once('"')
                {
                    found.push(join(&dir, rel));
                }
            }
            world.deps.insert(dir, found);
        }
        if let Ok(entries) = std::fs::read_dir(root.join("packages")) {
            let mut names: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            names.sort();
            for path in names {
                if path.extension().is_none_or(|e| e != "toml") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                let one = |key: &str| quoted(&text, key).into_iter().next().unwrap_or_default();
                let mut depends = quoted(&text, "depends");
                depends.extend(quoted(&text, "build_depends"));
                world.packages.push(Package {
                    name: one("name"),
                    kind: one("kind"),
                    image: one("image"),
                    needs: quoted(&text, "needs"),
                    depends,
                    build: one("build"),
                });
            }
        }
        world
    }

    /// The member directories, which a test walks to see that none is left without a reach.
    #[cfg(test)]
    pub fn members(&self) -> Vec<&str> {
        self.deps.keys().map(String::as_str).collect()
    }

    /// The names of the packages.
    #[cfg(test)]
    pub fn package_names(&self) -> Vec<&str> {
        self.packages.iter().map(|p| p.name.as_str()).collect()
    }

    /// The member that holds `path`.
    fn member_of(&self, path: &str) -> Option<&str> {
        self.deps
            .keys()
            .map(String::as_str)
            .filter(|dir| path.starts_with(&format!("{dir}/")) || path == *dir)
            .max_by_key(|dir| dir.len())
    }

    /// Every member that links `dir`, directly or through another crate.
    fn dependents(&self, dir: &str) -> Vec<&str> {
        let mut found: Vec<&str> = Vec::new();
        let mut todo: Vec<&str> = vec![dir];
        while let Some(next) = todo.pop() {
            for (member, deps) in &self.deps {
                if deps.iter().any(|d| d == next) && !found.contains(&member.as_str()) {
                    found.push(member);
                    todo.push(member);
                }
            }
        }
        found
    }

    /// The reach of a program that links a crate: the row of its own directory, and for a probe
    /// program the groups of the probes named after it (every guest group when none is).
    fn program_reach(&self, dir: &str, known: &[(String, String)]) -> Option<Vec<&'static str>> {
        if let Some((_, targets)) = GROUP_RULES
            .iter()
            .find(|(p, _)| format!("{dir}/").starts_with(p))
        {
            return Some(targets.to_vec());
        }
        if let Some(name) = dir.strip_prefix("tests/") {
            let probes = probes_of(&[format!("tests/{name}/x")], known);
            let mut out: Vec<&'static str> = vec!["host", "kernel"];
            if probes.is_empty() {
                out.extend(SERVICE);
            }
            for (_, group) in probes {
                out.extend(static_name(&group));
            }
            return Some(out);
        }
        if dir.starts_with("xtask") || dir.starts_with("tools/") {
            return Some(TOOLING.to_vec());
        }
        None
    }

    /// The reach of a path in a crate or in a recipe, from the graph; `None` when the graph says
    /// nothing (the path then reaches every group).
    fn derived(&self, path: &str, known: &[(String, String)]) -> Option<Reach> {
        if let Some(dir) = self.member_of(path) {
            let users = self.dependents(dir);
            if users.is_empty() {
                return None;
            }
            let mut targets: Vec<&'static str> = vec!["host", "kernel"];
            for user in &users {
                if user.starts_with("lib/") || user.starts_with("proto/") {
                    continue;
                }
                for t in self.program_reach(user, known)? {
                    if !targets.contains(&t) {
                        targets.push(t);
                    }
                }
            }
            let covers = all_groups_static().iter().all(|g| targets.contains(g));
            if targets.contains(&EVERYTHING) || covers {
                return Some(Reach {
                    rule: format!(
                        "{dir}: linked by {} crates, among them every group's",
                        users.len()
                    ),
                    targets: ALL.to_vec(),
                });
            }
            return Some(Reach {
                rule: format!("{dir}: linked by {} crates", users.len()),
                targets,
            });
        }
        self.package_reach(path)
    }

    /// The reach of a recipe of `packages/`, of the source of a port or of the script that builds a
    /// package: the groups of what needs the package, and the package job.
    fn package_reach(&self, path: &str) -> Option<Reach> {
        let name = if let Some(rest) = path.strip_prefix("packages/") {
            rest.strip_suffix(".toml")?.to_owned()
        } else if let Some(rest) = path.strip_prefix("ports/") {
            let port = rest.split('/').next()?;
            match PORT_ALIASES.iter().find(|(p, _)| *p == port) {
                Some((_, "")) => return None,
                Some((_, rule)) => {
                    return GROUP_RULES
                        .iter()
                        .find(|(p, _)| rule.starts_with(p))
                        .map(|(_, t)| Reach {
                            rule: format!("ports/{port}: the code of {rule}"),
                            targets: t.to_vec(),
                        });
                }
                None => port.to_owned(),
            }
        } else if path.starts_with("tools/build-") {
            self.packages
                .iter()
                .find(|p| p.build == path)
                .map(|p| p.name.clone())?
        } else {
            return None;
        };
        let package = self.packages.iter().find(|p| p.name == name)?;
        let mut users: Vec<&Package> = vec![package];
        loop {
            let more: Vec<&Package> = self
                .packages
                .iter()
                .filter(|p| !users.iter().any(|u| u.name == p.name))
                .filter(|p| p.depends.iter().any(|d| users.iter().any(|u| &u.name == d)))
                .collect();
            if more.is_empty() {
                break;
            }
            users.extend(more);
        }
        let mut targets: Vec<&'static str> = vec!["host", "kernel", "pkg"];
        let mut add = |list: &[&'static str]| {
            for t in list {
                if !targets.contains(t) {
                    targets.push(t);
                }
            }
        };
        for u in &users {
            if u.kind == "base" && u.image == "shell" {
                return Some(Reach {
                    rule: format!(
                        "{name}: part of the base that every image holds ({})",
                        u.name
                    ),
                    targets: ALL.to_vec(),
                });
            }
            if u.needs.iter().any(|n| n == "net") || u.image == "net" || u.image == "fstack" {
                add(NET);
            }
            if u.needs.iter().any(|n| n == "display" || n == "input") || u.image == "games" {
                add(GRAPHICS);
            }
            if u.name.contains("doom") || u.name == "freedoom" {
                add(&["doom-probe"]);
            }
            if u.image == "shell" {
                add(SERVICE);
            }
        }
        Some(Reach {
            rule: format!("package {name}: used by {}", users.len()),
            targets,
        })
    }
}

/// The sources under `ports/` whose name is no package: the directory they belong to, or nothing
/// (a port that no rule can place runs everything).
const PORT_ALIASES: &[(&str, &str)] = &[("desk", "apps/desk/"), ("openwf", "lib/wfc/")];

/// The guest groups of a full run, as static names.
fn all_groups_static() -> Vec<&'static str> {
    START_ORDER
        .iter()
        .copied()
        .filter(|g| *g != "smoke" && *g != "host" && *g != "kernel")
        .collect()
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
    /// A draft: the host group and the jobs that are new in the full run.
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
pub fn plan(paths: &[String], mode: Mode, known: &[(String, String)], world: &World) -> Scope {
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
            notes: vec![
                "a draft runs the host group and the new jobs only: mark it ready for review"
                    .to_owned(),
            ],
        };
    }
    let mut targets: Vec<&'static str> = Vec::new();
    let mut notes = Vec::new();
    let mut sample = false;
    let mut docs_only = true;
    for path in paths {
        let reached = reach(path, world, known);
        if mode == Mode::Short
            && (reached.rule == "no rule"
                || matches!(
                    path.as_str(),
                    ".github/workflows/ci.yml" | "xtask/src/ci_scope.rs"
                ))
        {
            return everything("full", vec![format!("{path}: run every group")]);
        }
        if !reached.is_docs() {
            docs_only = false;
        }
        if reached.is_all() {
            sample = true;
            notes.push(format!("{path}: reaches every group ({})", reached.rule));
        } else {
            for t in reached.targets {
                if !targets.contains(&t) {
                    targets.push(t);
                }
            }
        }
    }
    let wide = sample
        || paths
            .iter()
            .any(|p| WIDE_BREAKS.iter().any(|w| p.starts_with(w)));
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
    if sample {
        for name in SAMPLE {
            if !known
                .iter()
                .any(|(probe, group)| probe == name && groups.contains(group))
            {
                smoke_probes.push(name.to_owned());
            }
        }
        notes.push(format!(
            "sample: fixed smoke plus {}; the merge batch is the full gate",
            SAMPLE.join(", ")
        ));
    }
    for (name, group) in probes_of(paths, known) {
        if groups.contains(&group) {
            notes.push(format!("probe {name}: its group {group} runs"));
        } else if !smoke_probes.contains(&name) {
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
            notes.push(format!("skipped {group}: the merge batch runs it"));
        }
    }
    for extra in EXTRAS {
        if !extras.contains(&extra) {
            notes.push(format!("skipped {extra}: the merge batch runs it"));
        }
    }
    Scope {
        tier: if sample { "short sample" } else { "short" },
        groups,
        extras,
        smoke_probes,
        families,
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

/// The list of what a full run executes; a test of `ci.rs` keeps it equal to the run.
const FULL_RUN: &str = "tests/ci/full-run.txt";

/// The jobs of the full run that `head` holds and `base` does not: the lines of `FULL_RUN`
/// without their place (`lane 0`, `tail step`), so a job that moves is no new job.
fn new_jobs<'a>(base: &str, head: &'a str) -> Vec<&'a str> {
    fn job(line: &str) -> &str {
        line.split_once(": ").map_or(line, |(_, job)| job)
    }
    let old: Vec<&str> = base.lines().map(job).collect();
    head.lines()
        .map(job)
        .filter(|j| !j.is_empty() && !old.contains(j))
        .collect()
}

/// A job that is new in the full run runs in the request's own run, drafts included: a probe
/// joins the smoke job when the run would leave it out, and a step brings its group. `known` is
/// every probe with its group, `steps` every step with its group.
fn add_new(
    scope: &mut Scope,
    new: &[&str],
    known: &[(String, String)],
    steps: &[(String, String)],
) {
    for &job in new {
        let said = if let Some((_, group)) = known.iter().find(|(name, _)| name == job) {
            let families = scope.families.as_ref().map(|f| f.join(","));
            if scope.groups.contains(group) && break_runs(job, families.as_deref()) {
                format!("its group {group} runs")
            } else {
                if !scope.smoke_probes.iter().any(|p| p == job) {
                    scope.smoke_probes.push(job.to_owned());
                }
                if !scope.groups.iter().any(|g| g == SMOKE) {
                    scope.groups.push(SMOKE.to_owned());
                }
                "added to the smoke job".to_owned()
            }
        } else if let Some((_, group)) = steps.iter().find(|(name, _)| name == job) {
            if let Some(extra) = EXTRAS.iter().find(|e| *e == group) {
                if !scope.extras.contains(extra) {
                    scope.extras.push(extra);
                }
            } else if group != "build" && !scope.groups.contains(group) {
                scope.groups.push(group.clone());
            }
            format!("its group {group} runs")
        } else {
            "no probe or step has this name: this run does not hold it".to_owned()
        };
        scope
            .notes
            .push(format!("new in the full run: {job} ({said})"));
    }
}

/// `FULL_RUN` as the commit `base` has it.
fn full_run_at(base: &str) -> Result<String, String> {
    let out = Command::new("git")
        .args(["show", &format!("{base}:{FULL_RUN}")])
        .output()
        .map_err(|e| format!("git show: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git show {base}:{FULL_RUN} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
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
/// GitHub Actions, writes the outputs `areas`, `shares` (the matrix, `ci_shares.rs`), `retry_limit`, `breaks` and `smoke_probes`.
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
    let base_list = base
        .as_deref()
        .filter(|_| mode != Mode::Everything)
        .map(full_run_at);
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
    let mut scope = plan(
        &paths,
        mode,
        &super::ci::probe_groups(),
        &World::read(&super::root()),
    );
    if let Some(note) = read_note.take() {
        scope.notes.insert(0, note);
    }
    match base_list {
        Some(Ok(old)) => {
            let head = std::fs::read_to_string(super::root().join(FULL_RUN))
                .map_err(|e| format!("{FULL_RUN}: {e}"))?;
            add_new(
                &mut scope,
                &new_jobs(&old, &head),
                &super::ci::probe_groups(),
                &super::ci::step_groups(),
            );
        }
        Some(Err(e)) => scope
            .notes
            .push(format!("new in the full run: not read ({e})")),
        None => {}
    }
    let breaks = scope
        .families
        .as_ref()
        .map_or_else(|| "all".to_owned(), |f| f.join(","));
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
    let areas: Vec<String> = scope
        .groups
        .iter()
        .cloned()
        .chain(scope.extras.iter().map(|e| (*e).to_owned()))
        .collect();
    let shares = super::ci::shares::shares(&super::ci::shares::Inputs {
        areas: areas.clone(),
        families: Some(breaks.clone()),
        smoke: scope.smoke_probes.clone(),
    });
    println!("shares: {}", shares.len());
    let outputs = format!(
        "areas={}\nshares={}\nplan={}\nretry_limit={}\nbreaks={breaks}\nsmoke_probes={}\n",
        areas.join(","),
        super::ci::shares::matrix(&shares),
        super::ci::shares::digest(&shares),
        super::ci::shares::retry_limit(&areas),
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

    fn world() -> World {
        World::read(&super::super::root())
    }

    fn short(list: &[&str]) -> Scope {
        plan(&paths(list), Mode::Short, &known(), &world())
    }

    #[test]
    fn a_full_run_is_every_group_and_every_job_and_every_break() {
        let s = plan(
            &paths(&["docs/debugging.md"]),
            Mode::Everything,
            &known(),
            &world(),
        );
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.extras, EXTRAS);
        assert_eq!(s.families, None);
    }

    #[test]
    fn the_matrix_starts_the_longest_groups_first() {
        let all = all_groups();
        assert_eq!(all.first().map(String::as_str), Some("net-1"));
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
    fn wide_changes_sample_images_only_on_the_short_tier() {
        for path in [
            "kernel/src/main.rs",
            "kcore/src/lib.rs",
            "lib/abi/src/lib.rs",
            "services/init/src/main.rs",
            "lib/rt/src/lib.rs",
            "tools/build-relibc.py",
            "rust-toolchain.toml",
            "lib/levels/src/lib.rs",
            "lib/posix-abi/src/lib.rs",
        ] {
            let s = short(&[path]);
            assert_eq!(s.groups, ["kernel", "smoke", "host"], "{path}");
            assert_eq!(s.smoke_probes, SAMPLE, "{path}");
            assert!(s.extras.is_empty());
            assert!(cost(&s) <= 5400 && longest_path(&s) <= 1500);
            for mode in [Mode::GroupsFull, Mode::Everything] {
                assert_eq!(
                    plan(&paths(&[path]), mode, &known(), &world()).groups,
                    all_groups()
                );
            }
        }
        for name in SAMPLE {
            assert!(known().iter().any(|(probe, _)| probe == name));
        }
    }

    #[test]
    fn unknown_paths_and_gate_changes_keep_the_full_run() {
        for path in [
            ".github/workflows/ci.yml",
            "xtask/src/ci_scope.rs",
            "something/new.txt",
        ] {
            let s = short(&["kernel/src/main.rs", path]);
            assert_eq!(s.groups, all_groups(), "{path}");
            assert_eq!(s.extras, EXTRAS, "{path}");
        }
    }

    #[test]
    fn xtask_and_tools_alone_run_the_short_tier() {
        let s = short(&["xtask/src/main.rs", "tools/probe-validate.sh", "Cargo.lock"]);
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
        let s = plan(
            &paths(&["kernel/src/main.rs"]),
            Mode::Draft,
            &known(),
            &world(),
        );
        assert_eq!(s.groups, ["host"]);
        assert_eq!(s.tier, "draft");
        let s = plan(&[], Mode::Draft, &known(), &world());
        assert_eq!(s.groups, ["host"]);
    }

    #[test]
    fn a_single_service_runs_the_smoke_the_kernel_and_its_groups() {
        let s = short(&["services/netd/src/lib.rs"]);
        assert_eq!(
            s.groups,
            ["net-1", "net-2", "budgets", "kernel", "smoke", "host"]
        );
        assert_eq!(s.extras, ["nginx-probe"]);
        let s = short(&["services/clock/src/lib.rs"]);
        assert!(
            s.groups.contains(&"guests-1".to_owned()) && s.groups.contains(&"smoke".to_owned())
        );
        assert!(!s.groups.contains(&"os-test".to_owned()));
    }

    #[test]
    fn the_sample_keeps_the_groups_of_narrower_paths() {
        let s = short(&["docs/x.md", "services/pkgd/src/lib.rs"]);
        assert_eq!(s.groups, ["net-1", "net-2", "kernel", "smoke", "host"]);
        assert_eq!(s.extras, ["pkg"]);
        let s = short(&["docs/x.md", "services/pkgd/src/lib.rs", "kcore/src/x.rs"]);
        assert_eq!(s.groups, ["net-1", "net-2", "kernel", "smoke", "host"]);
        assert_eq!(s.extras, ["pkg"]);
        assert_eq!(s.smoke_probes, SAMPLE);
    }

    #[test]
    fn a_probe_the_diff_touches_runs_in_the_smoke_job_unless_its_group_runs() {
        let known = vec![
            ("net-wget".to_owned(), "net-1".to_owned()),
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
                ("net-wget".to_owned(), "net-1".to_owned())
            ]
        );
        let s = plan(&p, Mode::Short, &known, &world());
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
            &world(),
        );
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.extras.len(), 3);
        assert!(s.families.is_some_and(|f| !f.contains(&"layer")));
        let tools = paths(&["xtask/src/ci.rs"]);
        assert_eq!(
            plan(&tools, Mode::GroupsFull, &known(), &world()).families,
            None
        );
    }

    #[test]
    fn no_known_path_runs_everything() {
        let s = plan(&[], Mode::Short, &known(), &world());
        assert_eq!(s.groups, all_groups());
        assert_eq!(s.families, None);
    }

    #[test]
    fn a_job_is_new_by_its_name_alone() {
        let base = "lane 0: a\ntail step: s\n";
        let head = "lane 1: a\npool step: s\nlane 0: b\nquiet boot: c\n";
        assert_eq!(new_jobs(base, head), ["b", "c"]);
    }

    #[test]
    fn a_draft_runs_a_job_that_is_new_in_the_full_run() {
        let known = [
            ("smp 10 CPUs".to_owned(), "kernel".to_owned()),
            ("x".to_owned(), "guests-1".to_owned()),
        ];
        let steps = [("obj lock sites".to_owned(), "kernel".to_owned())];
        let mut scope = plan(&[], Mode::Draft, &known, &World::read(&crate::root()));
        add_new(&mut scope, &["smp 10 CPUs"], &known, &steps);
        assert_eq!(scope.groups, ["host", SMOKE]);
        assert_eq!(scope.smoke_probes, ["smp 10 CPUs"]);
        add_new(&mut scope, &["obj lock sites", "gone"], &known, &steps);
        assert_eq!(scope.groups, ["host", SMOKE, "kernel"]);
        assert!(
            scope
                .notes
                .iter()
                .any(|n| n.starts_with("new in the full run: gone (no probe"))
        );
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
            &world(),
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
            g if g.starts_with("open-posix-") => (500 + 676 + 804) / 6,
            "net-1" | "net-2" => 230 + (2215 - 230) / 2,
            "layer-walk" => 230 + 720,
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

    /// The time from the start to the end of a run with enough runners: the build, then the
    /// longest job.
    fn longest_path(scope: &Scope) -> u32 {
        BUILD
            + scope
                .groups
                .iter()
                .map(String::as_str)
                .chain(scope.extras.iter().copied())
                .map(|job| priced(scope, job))
                .max()
                .unwrap_or(0)
    }

    fn priced(scope: &Scope, job: &str) -> u32 {
        let mut total = seconds(job);
        if job == SMOKE {
            for name in &scope.smoke_probes {
                if !crate::ci::SMOKE.contains(&name.as_str()) {
                    total += crate::ci::weight(name);
                }
            }
        }
        total
    }

    fn cost(scope: &Scope) -> u32 {
        BUILD
            + scope.groups.iter().map(|g| priced(scope, g)).sum::<u32>()
            + scope.extras.iter().map(|e| seconds(e)).sum::<u32>()
    }

    /// The short tier before the build graph gave the crates and the ports their rules: a path
    /// with no row reached every group.
    fn rows_only_cost(paths: &[String], known: &[(String, String)]) -> u32 {
        cost(&plan(paths, Mode::Short, known, &World::default()))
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
        let full = cost(&plan(&[], Mode::Everything, &known, &world()));
        let (mut before, mut first, mut tiers) = (0, 0, 0);
        let (mut longest_short, mut everything) = (0, 0);
        for (n, paths) in &prs {
            let s = plan(paths, Mode::Short, &known, &world());
            let c = cost(&s);
            for note in s.notes.iter().filter(|n| n.contains("reaches every group")) {
                println!("    {note}");
            }
            println!(
                "#{n}: {} files, tier {}: {:.1} h ({})",
                paths.len(),
                s.tier,
                f64::from(c) / 3600.0,
                s.groups.join(" ")
            );
            assert!(c <= full + seconds("smoke"), "#{n}");
            before += full;
            first += rows_only_cost(paths, &known);
            tiers += c;
            if s.groups.len() < all_groups().len() {
                longest_short = longest_short.max(longest_path(&s));
            } else {
                everything += 1;
            }
        }
        let h = |s: u32| f64::from(s) / 3600.0;
        println!(
            "{} requests: every group {:.1} h, rows only {:.1} h, with the build graph {:.1} h of job time",
            prs.len(),
            h(before),
            h(first),
            h(tiers)
        );
        println!(
            "{everything} of {} run every group; the longest path of the others: {:.1} minutes",
            prs.len(),
            f64::from(longest_short) / 60.0
        );
        assert!(tiers <= first && first < before);
        assert!(everything < 13);
    }

    /// 22 December: git diff --name-only MERGE^1 MERGE for each numbered
    /// merge into batches 66 through 74. Joint merges count as one diff.
    #[test]
    fn price_the_sample_on_both_days_of_merges() {
        let known = known();
        let world = world();
        let full = cost(&plan(&[], Mode::Everything, &known, &world));
        for (day, data) in [
            (21, include_str!("../ci-scope-fixtures.txt")),
            (22, include_str!("../ci-scope-22.txt")),
        ] {
            let mut merges = std::collections::BTreeMap::<_, Vec<String>>::new();
            for line in data.lines() {
                let (id, path) = line.split_once(' ').unwrap();
                merges.entry(id).or_default().push(path.to_owned());
            }
            let (mut old, mut new) = (0, 0);
            for (id, paths) in &merges {
                let scope = plan(paths, Mode::Short, &known, &world);
                let before = if paths.iter().any(|p| reach(p, &world, &known).is_all()) {
                    full
                } else if paths.iter().any(|p| p == "xtask/src/ci_scope.rs") {
                    let mut previous = paths.clone();
                    for p in &mut previous {
                        if p == "xtask/src/ci_scope.rs" {
                            *p = "xtask/src/tool.rs".to_owned();
                        }
                    }
                    cost(&plan(&previous, Mode::Short, &known, &world))
                } else {
                    cost(&scope)
                };
                old += before;
                new += cost(&scope);
                println!(
                    "price {day} {id} {before} {} {} {}",
                    cost(&scope),
                    longest_path(&scope),
                    scope.tier
                );
            }
            println!("day {day} {} {old} {new}", merges.len());
            assert!(merges.len() >= 25 && new < old);
        }
    }

    #[test]
    fn every_crate_service_app_package_and_port_has_a_rule() {
        let world = world();
        let known = known();
        let members = world.members();
        assert!(members.len() > 150, "the workspace was not read");
        let mut problems: Vec<String> = Vec::new();
        for dir in members {
            let path = format!("{dir}/src/x.rs");
            let row = GROUP_RULES.iter().find(|(p, _)| path.starts_with(p));
            let specific =
                row.is_some_and(|(p, _)| *p != "tests/" && *p != "xtask/" && *p != "tools/");
            match dir.split('/').next().unwrap() {
                // The programs of the guests have a row of their own.
                "services" | "apps" | "boot" | "kernel" | "kcore" | "karch" | "kboot" => assert!(
                    specific,
                    "{dir} has no row in GROUP_RULES: add one (a path with no rule runs every group)"
                ),
                // A crate that something links gets its reach from the graph; one that nothing
                // links needs a row.
                "lib" | "proto" if !(specific || world.derived(&path, &known).is_some()) => {
                    problems.push(format!(
                        "{dir} is linked by no crate and has no row in GROUP_RULES: add one"
                    ));
                }
                _ => {}
            }
        }
        assert!(problems.is_empty(), "{problems:#?}");
        for name in world.package_names() {
            assert!(
                world
                    .package_reach(&format!("packages/{name}.toml"))
                    .is_some(),
                "package {name} has no reach"
            );
        }
        for entry in std::fs::read_dir(super::super::root().join("ports"))
            .unwrap()
            .flatten()
        {
            let port = entry.file_name().to_string_lossy().into_owned();
            let reach = world.package_reach(&format!("ports/{port}/x"));
            assert!(
                reach.is_some(),
                "ports/{port} is no package and has no alias in PORT_ALIASES"
            );
        }
    }

    #[test]
    fn the_graph_gives_a_crate_the_groups_of_what_links_it() {
        let world = world();
        let known = known();
        let users = world.dependents("lib/abi");
        assert!(users.contains(&"services/netd") && users.contains(&"lib/posix-abi"));
        let reach = reach("lib/virtio-net/src/lib.rs", &world, &known);
        assert_eq!(reach.targets, NET, "an explicit row decides first");
        // A crate that only the network service links reaches the network groups.
        let reach = reach_of(&world, "lib/ena/src/lib.rs", &known);
        assert!(!reach.is_all(), "{}", reach.rule);
        assert!(reach.targets.contains(&"net-1") || reach.targets.contains(&"guests-1"));
        // The ports are the packages of their names: the games reach the graphics groups and the
        // package job, the base reaches everything.
        let doom = reach_of(&world, "ports/doomgeneric/keys.c", &known);
        assert!(doom.targets.contains(&"doom-probe") && doom.targets.contains(&"pkg"));
        assert!(reach_of(&world, "packages/busybox.toml", &known).is_all());
        assert!(reach_of(&world, "packages/musl-fts.toml", &known).is_all());
        assert!(
            reach_of(&world, "tools/build-nano.py", &known)
                .targets
                .contains(&"pkg")
        );
        assert!(!reach_of(&world, "packages/nano.toml", &known).is_all());
        // An unknown path still runs everything.
        assert!(reach_of(&world, "somewhere/new.rs", &known).is_all());
        assert!(reach_of(&World::default(), "lib/ena/src/lib.rs", &known).is_all());
    }

    fn reach_of(world: &World, path: &str, known: &[(String, String)]) -> Reach {
        reach(path, world, known)
    }
}
