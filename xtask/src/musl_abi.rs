// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of `cargo xtask abi` against musl: the layouts and constants of
//! the headers of relibc (the sysroot of libc.so) are compared with those of
//! musl 1.2.5 for aarch64 (`third-party/musl-headers`, which `PIN` fixes by
//! the digest of its tree). Series 0.10 takes musl's layouts, so that a
//! program built for musl (Rust with the `libc` crate for
//! `aarch64-unknown-linux-musl`, C with any musl toolchain) finds the same
//! sizes, offsets and numbers in libc.so.
//!
//! `tools/musl-abi.txt` lists what is compared. The list becomes one C file
//! that is built against each tree and read from a data section: no code of
//! it runs. A row that a tree cannot compile is absent in that tree. A name
//! that relibc lacks passes (a program that uses it fails to build, which is
//! no break of the ABI) and goes to `target/abi/musl-missing.txt`. Every
//! other difference fails unless `tools/musl-abi-allow.txt` names it with
//! both values, and an entry that no difference matches fails too, so the
//! list holds what was reviewed and nothing else.

use pkgfmt::sha;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The value a row has where its expression does not compile.
const ABSENT: i64 = 0x5a5a_5a5a_5a5a_5a5a;
/// The version of musl the headers come from.
const VERSION: &str = "1.2.5";

const HEADERS: &str = "errno fcntl signal sys/stat sys/types sys/mman sys/socket sys/epoll sys/eventfd \
sys/signalfd sys/timerfd sys/wait sys/time sys/uio sys/un sys/resource sys/utsname sys/ioctl \
sys/select sys/statvfs sys/ipc sys/sem sys/shm sys/msg sys/times sys/file sys/random poll unistd \
time limits netinet/in netinet/tcp arpa/inet netdb termios dirent setjmp pthread sched spawn stdio \
stdlib locale pwd grp semaphore glob regex wordexp utime ucontext dlfcn fnmatch langinfo mqueue \
sys/sysinfo wchar stddef stdint net/if ifaddrs syslog";

/// One row of the comparison: its name and the C expression of its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub label: String,
    pub expr: String,
}

/// The rows of the list `tools/musl-abi.txt`.
pub fn parse_spec(text: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |label: String, expr: String| -> Result<(), String> {
        if !seen.insert(label.clone()) {
            return Err(format!("musl-abi.txt: {label} is listed twice"));
        }
        rows.push(Row { label, expr });
        Ok(())
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |what: &str| format!("musl-abi.txt line {}: {what}", n + 1);
        let (kind, rest) = line.split_once(' ').ok_or_else(|| bad("no operands"))?;
        match kind {
            "type" => {
                let t = rest.trim();
                add(format!("sizeof {t}"), format!("sizeof({t})"))?;
                add(format!("alignof {t}"), format!("_Alignof({t})"))?;
            }
            "fields" => {
                let (t, names) = fields_operands(rest).ok_or_else(|| bad("fields T f ..."))?;
                for f in names {
                    add(
                        format!("{t}.{f} off"),
                        format!("__builtin_offsetof({t},{f})"),
                    )?;
                    add(format!("{t}.{f} size"), format!("sizeof((({t}*)0)->{f})"))?;
                }
            }
            "const" => {
                for name in rest.split_whitespace() {
                    add(name.to_string(), format!("(long long)({name})"))?;
                }
            }
            other => return Err(bad(&format!("{other}: unknown line kind"))),
        }
    }
    if rows.is_empty() {
        return Err("musl-abi.txt lists nothing".into());
    }
    Ok(rows)
}

/// `struct stat st_dev st_ino` into the type and the members: the members are
/// the words after the last word that is no member name, which is found as
/// the type being `struct T` or one word.
fn fields_operands(rest: &str) -> Option<(String, Vec<&str>)> {
    let words: Vec<&str> = rest.split_whitespace().collect();
    let take = if words.first() == Some(&"struct") || words.first() == Some(&"union") {
        2
    } else {
        1
    };
    if words.len() <= take {
        return None;
    }
    Some((words[..take].join(" "), words[take..].to_vec()))
}

/// The C file for one tree: the includes that exist there and one row of the
/// table for each entry of `rows` that is not in `absent`.
fn source(rows: &[Row], absent: &BTreeSet<usize>) -> (String, usize) {
    let mut out = String::from("#define _GNU_SOURCE 1\n#define _ALL_SOURCE 1\n");
    for h in HEADERS.split_whitespace() {
        out.push_str(&format!(
            "#if __has_include(<{h}.h>)\n#include <{h}.h>\n#endif\n"
        ));
    }
    out.push_str("__attribute__((section(\"abi_rows\"),used)) const long long abi_table[] = {\n");
    let first = out.lines().count() + 1;
    for (i, row) in rows.iter().enumerate() {
        if absent.contains(&i) {
            out.push_str(&format!("  {ABSENT}LL,\n"));
        } else {
            out.push_str(&format!("  (long long)({}),\n", row.expr));
        }
    }
    out.push_str("};\n");
    (out, first)
}

/// The rows a clang error log blames: the line `first + i` of the file.
fn blamed(log: &str, file: &Path, first: usize, rows: usize) -> BTreeSet<usize> {
    let prefix = format!("{}:", file.display());
    let mut out = BTreeSet::new();
    for line in log.lines() {
        let Some(rest) = line.strip_prefix(&prefix) else {
            continue;
        };
        let Some((number, rest)) = rest.split_once(':') else {
            continue;
        };
        if !rest.contains("error") {
            continue;
        }
        if let Ok(n) = number.parse::<usize>()
            && n >= first
            && n - first < rows
        {
            out.insert(n - first);
        }
    }
    out
}

fn clang_resource_include() -> Result<PathBuf, String> {
    let dir =
        crate::stdout_of(Command::new(crate::abi_fingerprint::clang()).arg("-print-resource-dir"))?;
    Ok(PathBuf::from(dir.trim()).join("include"))
}

/// The values of every row in the headers `dirs` (the first holds the most
/// specific names), with `ABSENT` for a row that does not compile.
fn values(name: &str, rows: &[Row], dirs: &[PathBuf], work: &Path) -> Result<Vec<i64>, String> {
    std::fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
    let file = work.join(format!("{name}.c"));
    let object = work.join(format!("{name}.o"));
    let section = work.join(format!("{name}.bin"));
    let resource = clang_resource_include()?;
    let mut absent = BTreeSet::new();
    for _ in 0..8 {
        let (text, first) = source(rows, &absent);
        std::fs::write(&file, text).map_err(|e| format!("{}: {e}", file.display()))?;
        let mut cc = Command::new(crate::abi_fingerprint::clang());
        cc.args([
            "--target=aarch64-linux-gnu",
            "-nostdinc",
            "-fno-stack-protector",
            "-fno-builtin",
            "-std=gnu11",
            "-w",
            "-ferror-limit=0",
            "-fno-pic",
        ]);
        for d in dirs {
            cc.arg("-isystem").arg(d);
        }
        cc.arg("-isystem").arg(&resource);
        let output = cc
            .arg("-c")
            .arg(&file)
            .arg("-o")
            .arg(&object)
            .output()
            .map_err(|e| format!("{cc:?}: {e}"))?;
        if output.status.success() {
            let _ = std::fs::remove_file(&section);
            crate::run_cmd(
                Command::new(crate::llvm_tool("llvm-objcopy")?)
                    .arg("--dump-section")
                    .arg(format!("abi_rows={}", section.display()))
                    .arg(&object),
            )?;
            let bytes =
                std::fs::read(&section).map_err(|e| format!("{}: {e}", section.display()))?;
            if bytes.len() != rows.len() * 8 {
                return Err(format!(
                    "musl-abi: the table of {name} has {} bytes for {} rows",
                    bytes.len(),
                    rows.len()
                ));
            }
            return Ok(bytes
                .chunks(8)
                .map(|c| i64::from_le_bytes(c.try_into().expect("8 bytes")))
                .collect());
        }
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        let new = blamed(&log, &file, first, rows.len());
        if new.is_subset(&absent) {
            return Err(format!(
                "musl-abi: {name} does not compile outside the rows:\n{}",
                log.chars().take(3000).collect::<String>()
            ));
        }
        absent.extend(new);
    }
    Err(format!("musl-abi: {name} does not settle after 8 builds"))
}

/// One difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diff {
    pub label: String,
    pub relibc: i64,
    pub musl: i64,
}

fn show(v: i64) -> String {
    if v == ABSENT {
        "absent".into()
    } else {
        v.to_string()
    }
}

/// The rows that differ (a name of musl that relibc lacks goes to `missing`).
pub fn compare(rows: &[Row], relibc: &[i64], musl: &[i64]) -> (Vec<Diff>, Vec<String>) {
    let mut diffs = Vec::new();
    let mut missing = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let (r, m) = (relibc[i], musl[i]);
        if r == m {
            continue;
        }
        if r == ABSENT {
            missing.push(row.label.clone());
        } else {
            diffs.push(Diff {
                label: row.label.clone(),
                relibc: r,
                musl: m,
            });
        }
    }
    (diffs, missing)
}

/// The allowed differences of `tools/musl-abi-allow.txt`: `label | relibc |
/// musl | reason` for each, the values in decimal or `absent`.
pub fn parse_allow(text: &str) -> Result<BTreeMap<String, (i64, i64)>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |what: &str| format!("musl-abi-allow.txt line {}: {what}", n + 1);
        let parts: Vec<&str> = line.splitn(4, " | ").collect();
        let [label, relibc, musl, reason] = parts[..] else {
            return Err(bad("label | relibc | musl | reason"));
        };
        if reason.trim().is_empty() {
            return Err(bad("the reason is empty"));
        }
        let value = |s: &str| -> Result<i64, String> {
            if s.trim() == "absent" {
                Ok(ABSENT)
            } else {
                s.trim()
                    .parse()
                    .map_err(|_| bad(&format!("{s}: not a number")))
            }
        };
        if out
            .insert(label.trim().to_string(), (value(relibc)?, value(musl)?))
            .is_some()
        {
            return Err(bad(&format!("{label} is listed twice")));
        }
    }
    Ok(out)
}

/// The failures of a run: a difference nobody allowed, an allowed one whose
/// values moved, and an entry that no difference matches.
pub fn judge(diffs: &[Diff], allow: &BTreeMap<String, (i64, i64)>) -> Vec<String> {
    let mut failures = Vec::new();
    let mut used = BTreeSet::new();
    for d in diffs {
        match allow.get(&d.label) {
            None => failures.push(format!(
                "{} (relibc {}, musl {})",
                d.label,
                show(d.relibc),
                show(d.musl)
            )),
            Some(&(r, m)) if (r, m) != (d.relibc, d.musl) => failures.push(format!(
                "{} changed: relibc {}, musl {}; the list reviewed relibc {}, musl {}",
                d.label,
                show(d.relibc),
                show(d.musl),
                show(r),
                show(m)
            )),
            Some(_) => {
                used.insert(d.label.clone());
            }
        }
    }
    for label in allow.keys() {
        if !used.contains(label) && !failures.iter().any(|f| f.starts_with(label.as_str())) {
            failures.push(format!(
                "{label} is in musl-abi-allow.txt and no difference matches it any more"
            ));
        }
    }
    failures
}

/// The digest of a tree of files: the SHA-256 of the lines `<path> <SHA-256
/// of the file>` for every file, in the order of the paths.
pub fn tree_digest(root: &Path) -> Result<String, String> {
    fn walk(dir: &Path, root: &Path, rows: &mut Vec<(String, String)>) -> Result<(), String> {
        let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                walk(&path, root, rows)?;
            } else {
                let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                let mut buf = [0u8; 64];
                let hex = sha::hex(&sha::sha256(&bytes), &mut buf).to_string();
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace('\\', "/");
                rows.push((rel, hex));
            }
        }
        Ok(())
    }
    let mut rows = Vec::new();
    walk(root, root, &mut rows)?;
    rows.sort();
    let mut text = String::new();
    for (path, hex) in rows {
        text.push_str(&format!("{path} {hex}\n"));
    }
    let mut buf = [0u8; 64];
    Ok(sha::hex(&sha::sha256(text.as_bytes()), &mut buf).to_string())
}

/// The pin of the headers: `third-party/musl-headers/PIN`, one `key value`
/// line each, the key `tree-sha256` holding `tree_digest` of `include/`.
pub fn pinned_digest(pin: &str) -> Result<String, String> {
    let find = |key: &str| {
        pin.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')))
            .map(|v| v.trim().to_string())
    };
    if find("musl").as_deref() != Some(VERSION) {
        return Err(format!("musl-headers/PIN: the version is not {VERSION}"));
    }
    find("tree-sha256")
        .filter(|d| d.len() == 64 && d.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(|| "musl-headers/PIN: no tree-sha256 of 64 hex digits".into())
}

/// The check: the vendored headers are the pinned ones, and the layouts and
/// constants of `relibc_include` equal those of musl but for the reviewed
/// list.
pub fn check(tree: &Path, relibc_include: &[PathBuf]) -> Result<(), String> {
    let headers = tree.join("third-party/musl-headers");
    let pin = std::fs::read_to_string(headers.join("PIN"))
        .map_err(|e| format!("{}: {e}", headers.join("PIN").display()))?;
    let want = pinned_digest(&pin)?;
    let have = tree_digest(&headers.join("include"))?;
    if want != have {
        return Err(format!(
            "musl-abi: third-party/musl-headers/include is {have}, PIN says {want}"
        ));
    }
    let read = |name: &str| {
        let path = tree.join("tools").join(name);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let rows = parse_spec(&read("musl-abi.txt")?)?;
    let allow = parse_allow(&read("musl-abi-allow.txt")?)?;
    let work = crate::target_dir().join("abi/musl");
    let relibc = values("relibc", &rows, relibc_include, &work)?;
    let musl = values("musl", &rows, &[headers.join("include")], &work)?;
    let (diffs, missing) = compare(&rows, &relibc, &musl);
    let report = work.join("../musl-missing.txt");
    std::fs::write(&report, missing.join("\n") + "\n")
        .map_err(|e| format!("{}: {e}", report.display()))?;
    let failures = judge(&diffs, &allow);
    println!(
        "musl-abi: {} rows, {} equal, {} allowed, {} names relibc lacks ({})",
        rows.len(),
        rows.len() - diffs.len() - missing.len(),
        allow.len(),
        missing.len(),
        report.display()
    );
    if failures.is_empty() {
        return Ok(());
    }
    let mut message = String::from("musl-abi: relibc differs from musl 1.2.5 in:\n");
    for f in &failures {
        message.push_str(&format!("  {f}\n"));
    }
    message.push_str("fix relibc, or review the difference into tools/musl-abi-allow.txt");
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Vec<Row> {
        parse_spec("type struct stat\nfields struct stat st_dev\nconst O_RDONLY\n").unwrap()
    }

    #[test]
    fn the_list_becomes_rows() {
        let r = rows();
        let labels: Vec<&str> = r.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "sizeof struct stat",
                "alignof struct stat",
                "struct stat.st_dev off",
                "struct stat.st_dev size",
                "O_RDONLY"
            ]
        );
        assert_eq!(r[2].expr, "__builtin_offsetof(struct stat,st_dev)");
        assert!(parse_spec("const A\nconst A\n").is_err());
        assert!(parse_spec("frob A\n").is_err());
        assert!(parse_spec("# nothing\n").is_err());
        assert!(parse_spec("fields struct stat\n").is_err());
    }

    #[test]
    fn a_blamed_line_is_a_row() {
        let r = rows();
        let (text, first) = source(&r, &BTreeSet::new());
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[first - 1].contains("sizeof(struct stat)"));
        assert!(lines[first + 3].contains("O_RDONLY"));
        let file = Path::new("/w/x.c");
        let log = format!(
            "/w/x.c:{}:9: error: use of undeclared identifier 'O_RDONLY'\n/w/x.c:3:1: warning: x\n",
            first + 4
        );
        assert_eq!(blamed(&log, file, first, r.len()), BTreeSet::from([4]));
        let (again, _) = source(&r, &BTreeSet::from([4]));
        assert!(again.contains(&format!("{ABSENT}LL")));
        assert!(!again.contains("O_RDONLY"));
    }

    #[test]
    fn a_name_relibc_lacks_passes_and_a_difference_needs_its_entry() {
        let r = rows();
        let (diffs, missing) = compare(&r, &[4, 8, 0, 8, ABSENT], &[4, 8, 0, 8, 0]);
        assert!(diffs.is_empty());
        assert_eq!(missing, ["O_RDONLY"]);
        let (diffs, _) = compare(&r, &[96, 8, 0, 8, 0], &[56, 8, 0, 8, 0]);
        assert_eq!(
            diffs,
            [Diff {
                label: "sizeof struct stat".into(),
                relibc: 96,
                musl: 56
            }]
        );
        assert_eq!(judge(&diffs, &BTreeMap::new()).len(), 1);
        let allow = parse_allow("sizeof struct stat | 96 | 56 | reviewed\n").unwrap();
        assert!(judge(&diffs, &allow).is_empty());
        let moved = [Diff {
            relibc: 97,
            ..diffs[0].clone()
        }];
        assert_eq!(judge(&moved, &allow).len(), 1);
        let stale = parse_allow("O_RDONLY | 1 | 0 | gone\n").unwrap();
        assert_eq!(judge(&[], &stale).len(), 1);
        assert!(parse_allow("a | 1 | 2\n").is_err());
        assert!(parse_allow("a | 1 | 2 | \n").is_err());
        assert!(parse_allow("a | x | 2 | why\n").is_err());
        assert!(parse_allow("a | absent | 2 | why\na | 1 | 2 | again\n").is_err());
    }

    #[test]
    fn the_pin_names_the_version_and_a_digest() {
        let digest = "ab".repeat(32);
        assert_eq!(
            pinned_digest(&format!("musl 1.2.5\ntree-sha256 {digest}\n")).unwrap(),
            digest
        );
        assert!(pinned_digest(&format!("musl 1.2.4\ntree-sha256 {digest}\n")).is_err());
        assert!(pinned_digest("musl 1.2.5\ntree-sha256 xyz\n").is_err());
    }

    #[test]
    fn the_tree_digest_follows_names_and_bytes() {
        let dir = std::env::temp_dir().join(format!("musl-abi-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bits")).unwrap();
        std::fs::write(dir.join("a.h"), "a").unwrap();
        std::fs::write(dir.join("bits/b.h"), "b").unwrap();
        let first = tree_digest(&dir).unwrap();
        assert_eq!(first, tree_digest(&dir).unwrap());
        std::fs::write(dir.join("bits/b.h"), "c").unwrap();
        assert_ne!(first, tree_digest(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
