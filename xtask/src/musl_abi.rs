// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The check of `cargo xtask abi` against musl: the headers of relibc (the sysroot of
//! libc.so) are compared with those of musl 1.2.5 for aarch64
//! (`third-party/musl-headers`, which `PIN` fixes by the digest of its tree). Series 0.10
//! takes musl's layouts, so that a program built for musl (Rust with the `libc` crate for
//! `aarch64-unknown-linux-musl`, C with any musl toolchain) finds the same sizes, offsets and
//! numbers in libc.so.
//!
//! `tools/musl-abi-check.py` derives every row from musl's headers (each object-like macro and
//! enumerator, each structure, union and typedef with the offset, width and signedness of its
//! members, each prototype) and builds the same expressions against both trees; no code runs.
//! A difference fails unless `tools/musl-abi-allow.txt` names it (a line `label | relibc | musl
//! | reason`, where `*` in a label matches any characters and a value of `*` any value), and an
//! entry that no difference matches fails too, so the list holds what was reviewed and nothing
//! else. A name that relibc lacks is in `tools/musl-abi-missing.txt`, and one that disappears
//! from relibc fails the check; `cargo xtask abi --musl --bless` writes the list again.

use pkgfmt::sha;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The version of musl the headers come from.
const VERSION: &str = "1.2.5";

/// One difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diff {
    pub label: String,
    pub relibc: String,
    pub musl: String,
}

/// What the script printed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub rows: usize,
    pub diffs: Vec<Diff>,
    pub missing: BTreeSet<String>,
    pub conflicts: Vec<String>,
    /// Headers that fail to compile on their own in relibc though they do in musl.
    pub alone: Vec<String>,
    /// The functions the headers of relibc declare.
    pub declared: BTreeSet<String>,
}

/// The lines of `tools/musl-abi-check.py`.
pub fn parse_output(text: &str) -> Result<Found, String> {
    let mut found = Found::default();
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[..] {
            ["rows", n] => found.rows = n.parse().map_err(|_| format!("musl-abi: {line}"))?,
            ["diff", label, relibc, musl] => found.diffs.push(Diff {
                label: label.into(),
                relibc: relibc.into(),
                musl: musl.into(),
            }),
            ["missing", label] => {
                found.missing.insert(label.into());
            }
            ["conflict", tree, header] => found.conflicts.push(format!("{tree}: {header}")),
            ["alone", header] => found.alone.push(header.into()),
            ["declared", name] => {
                found.declared.insert(name.into());
            }
            _ => return Err(format!("musl-abi: the script printed {line:?}")),
        }
    }
    if found.rows == 0 {
        return Err("musl-abi: the script found no rows".into());
    }
    Ok(found)
}

/// An allowed difference: `label | relibc | musl | reason`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allowed {
    pub label: String,
    pub relibc: String,
    pub musl: String,
}

pub fn parse_allow(text: &str) -> Result<Vec<Allowed>, String> {
    let mut out: Vec<Allowed> = Vec::new();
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
        let entry = Allowed {
            label: label.trim().into(),
            relibc: relibc.trim().into(),
            musl: musl.trim().into(),
        };
        if out.iter().any(|e| e.label == entry.label) {
            return Err(bad(&format!("{label} is listed twice")));
        }
        out.push(entry);
    }
    Ok(out)
}

/// The failures of a run: a difference nobody allowed, an allowed one whose values moved, and
/// an entry that no difference matches.
/// A width or a flag of an integer type: 0, 1, 2, 4, 8 or 16 (the size of a string macro is
/// any length and goes with its expansion).
fn integer_width(value: &str) -> bool {
    matches!(value, "0" | "1" | "2" | "4" | "8" | "16")
}

/// `NAME size` and `NAME signed` of a macro or enumerator (not `sizeof T`, `alignof T`,
/// `signed T` or a member `struct S.f size`).
fn constant_type(label: &str) -> bool {
    let Some((name, kind)) = label.split_once(' ') else {
        return false;
    };
    (kind == "size" || kind == "signed")
        && !matches!(name, "sizeof" | "alignof" | "signed")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn judge(diffs: &[Diff], allow: &[Allowed]) -> Vec<String> {
    let mut failures = Vec::new();
    let mut used = vec![false; allow.len()];
    for d in diffs {
        // The type of a constant (its width or signedness) is ABI: it decides the conversions
        // compiled into a program (`n == UINT_MAX`), so no entry of the list can accept it.
        if constant_type(&d.label) && integer_width(&d.relibc) && integer_width(&d.musl) {
            failures.push(format!(
                "{} (relibc {}, musl {}): the type of a constant cannot be allowed",
                d.label, d.relibc, d.musl
            ));
            continue;
        }
        let Some(i) = allow.iter().position(|a| a.label == d.label) else {
            failures.push(format!(
                "{} (relibc {}, musl {})",
                d.label, d.relibc, d.musl
            ));
            continue;
        };
        let a = &allow[i];
        if a.relibc != d.relibc || a.musl != d.musl {
            failures.push(format!(
                "{} changed: relibc {}, musl {}; the list reviewed relibc {}, musl {}",
                d.label, d.relibc, d.musl, a.relibc, a.musl
            ));
        }
        used[i] = true;
    }
    for (a, used) in allow.iter().zip(used) {
        if !used {
            failures.push(format!(
                "{} is in musl-abi-allow.txt and no difference matches it any more",
                a.label
            ));
        }
    }
    failures
}

/// The names of musl that relibc lacks and the list does not hold.
pub fn lost(missing: &BTreeSet<String>, listed: &BTreeSet<String>) -> Vec<String> {
    missing.difference(listed).cloned().collect()
}

pub fn parse_list(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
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

/// The check: the vendored headers are the pinned ones, and the layouts, constants and
/// prototypes of `relibc_include` equal those of musl but for the reviewed list. With `bless`
/// the list of absent names is written again.
pub fn check(tree: &Path, relibc_include: &[PathBuf], bless: bool) -> Result<(), String> {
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
    let allow = parse_allow(&read("musl-abi-allow.txt")?)?;
    let work = crate::target_dir().join("abi/musl");
    let dirs: Vec<String> = relibc_include
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    let output = crate::stdout_of(
        Command::new("python3")
            .arg(tree.join("tools/musl-abi-check.py"))
            .arg(dirs.join(":"))
            .arg(headers.join("include"))
            .arg(&work),
    )?;
    let found = parse_output(&output)?;
    let list_path = tree.join("tools/musl-abi-missing.txt");
    if bless {
        let mut text = String::from(
            "# The names of musl 1.2.5 that relibc lacks (macros, types, members, functions, headers):\n\
             # written by `cargo xtask abi --musl --bless`; a name that leaves relibc fails the check.\n",
        );
        for n in &found.missing {
            text.push_str(n);
            text.push('\n');
        }
        std::fs::write(&list_path, text).map_err(|e| format!("{}: {e}", list_path.display()))?;
        println!(
            "musl-abi: {} absent names written to {}",
            found.missing.len(),
            list_path.display()
        );
    }
    // A function a header declares and libc.so does not export fails at the link of a program.
    let libc = crate::target_dir().join("libc-so/libc.so");
    let mut unexported: Vec<String> = Vec::new();
    if libc.exists() {
        let nm = crate::stdout_of(
            Command::new(crate::llvm_tool("llvm-nm")?)
                .args(["-D", "--defined-only"])
                .arg(&libc),
        )?;
        let exported: BTreeSet<&str> = nm
            .lines()
            .filter_map(|l| l.split_whitespace().last())
            .collect();
        unexported = found
            .declared
            .iter()
            .filter(|n| !exported.contains(n.as_str()))
            .cloned()
            .collect();
    }
    let unexported_path = tree.join("tools/musl-abi-unexported.txt");
    if bless && libc.exists() {
        let mut text = String::from(
            "# Functions that relibc's headers declare and libc.so does not export, written by\n\
             # `cargo xtask abi --musl --bless`; a function that joins them fails the check.\n",
        );
        for n in &unexported {
            text.push_str(n);
            text.push('\n');
        }
        std::fs::write(&unexported_path, text)
            .map_err(|e| format!("{}: {e}", unexported_path.display()))?;
    }
    let known_unexported =
        parse_list(&std::fs::read_to_string(&unexported_path).unwrap_or_default());
    let listed = parse_list(&read("musl-abi-missing.txt").unwrap_or_default());
    let mut failures = judge(&found.diffs, &allow);
    for h in &found.alone {
        failures.push(format!("<{h}> does not compile on its own in relibc"));
    }
    for name in &unexported {
        if !known_unexported.contains(name) {
            failures.push(format!(
                "{name} is declared in a header and libc.so does not export it"
            ));
        }
    }
    for name in lost(&found.missing, &listed) {
        failures.push(format!(
            "{name} is absent from relibc and not in musl-abi-missing.txt"
        ));
    }
    println!(
        "musl-abi: {} rows, {} differences ({} reviewed), {} absent names, {} headers that do not combine",
        found.rows,
        found.diffs.len(),
        allow.len(),
        found.missing.len(),
        found.conflicts.len()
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

    #[test]
    fn the_script_output_is_read() {
        let found = parse_output(
            "rows\t10\nconflict\tmusl\tsys/x.h\ndiff\tsizeof struct stat\t96\t56\nmissing\tAF_ALG\n",
        )
        .unwrap();
        assert_eq!(found.rows, 10);
        assert_eq!(found.diffs.len(), 1);
        assert_eq!(found.diffs[0].musl, "56");
        assert!(found.missing.contains("AF_ALG"));
        assert_eq!(found.conflicts, ["musl: sys/x.h"]);
        assert!(parse_output("nonsense\n").is_err());
        assert!(parse_output("").is_err());
    }

    fn diff(label: &str, relibc: &str, musl: &str) -> Diff {
        Diff {
            label: label.into(),
            relibc: relibc.into(),
            musl: musl.into(),
        }
    }

    #[test]
    fn a_difference_needs_its_entry_and_an_entry_its_difference() {
        let diffs = [diff("sizeof struct stat", "96", "56")];
        assert_eq!(judge(&diffs, &[]).len(), 1);
        let allow = parse_allow("sizeof struct stat | 96 | 56 | reviewed\n").unwrap();
        assert!(judge(&diffs, &allow).is_empty());
        let moved = [diff("sizeof struct stat", "97", "56")];
        assert_eq!(judge(&moved, &allow).len(), 1);
        let stale = parse_allow("O_RDONLY | 1 | 0 | gone\n").unwrap();
        assert_eq!(judge(&[], &stale).len(), 1);
        // No wildcard: a label and both values are exact.
        let star = parse_allow("PRI* size | * | * | strings\n").unwrap();
        assert_eq!(judge(&[diff("PRIx8 size", "3", "2")], &star).len(), 2);
        assert!(parse_allow("a | 1 | 2\n").is_err());
        assert!(parse_allow("a | 1 | 2 | \n").is_err());
        assert!(parse_allow("a | 1 | 2 | why\na | 1 | 2 | again\n").is_err());
    }

    #[test]
    fn a_name_that_leaves_relibc_is_lost() {
        let listed = parse_list("# c\nAF_ALG\n");
        let missing: BTreeSet<String> = ["AF_ALG".to_string(), "AF_PPPOX".to_string()].into();
        assert_eq!(lost(&missing, &listed), ["AF_PPPOX"]);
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

    /// The copy of musl's headers with `from` replaced by `to` in `file`; what the script says
    /// when it compares the copy with the original.
    fn mutated(file: &str, from: &str, to: &str) -> Option<String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let original = root.join("third-party/musl-headers/include");
        let clang = [
            "/opt/homebrew/opt/llvm/bin/clang",
            "/usr/bin/clang",
            "/usr/bin/clang-18",
        ]
        .iter()
        .any(|c| Path::new(c).exists());
        if !clang {
            return None;
        }
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let work = std::env::temp_dir().join(format!(
            "musl-abi-mutation-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&work);
        let copy = work.join("include");
        fn copy_tree(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for e in std::fs::read_dir(from).unwrap() {
                let e = e.unwrap();
                let target = to.join(e.file_name());
                if e.path().is_dir() {
                    copy_tree(&e.path(), &target);
                } else {
                    std::fs::copy(e.path(), target).unwrap();
                }
            }
        }
        copy_tree(&original, &copy);
        let path = copy.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(from), "{file} has no {from:?}");
        std::fs::write(&path, text.replacen(from, to, 1)).unwrap();
        let out = Command::new("python3")
            .arg(root.join("tools/musl-abi-check.py"))
            .arg(&copy)
            .arg(&original)
            .arg(work.join("rows"))
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&work);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn red(file: &str, from: &str, to: &str, label: &str) {
        let Some(out) = mutated(file, from, to) else {
            return;
        };
        let mark = format!("diff\t{label}\t");
        assert!(
            out.lines().any(|l| l.starts_with(&mark)),
            "a changed {file} ({from:?} to {to:?}) gives no difference {label:?}:\n{out}"
        );
    }

    #[test]
    fn the_type_of_a_constant_cannot_be_allowed() {
        let allow = parse_allow("UINT_MAX size | 8 | 4 | no\n").unwrap();
        assert_eq!(judge(&[diff("UINT_MAX size", "8", "4")], &allow).len(), 2);
        assert!(constant_type("EPOLLET signed"));
        assert!(!constant_type("sizeof struct stat"));
        assert!(!constant_type("struct stat.st_mode size"));
    }

    #[test]
    fn a_floating_point_constant_is_compared_by_its_bits() {
        red(
            "float.h",
            "#define DBL_EPSILON 2.22044604925031308085e-16",
            "#define DBL_EPSILON 0.25",
            "DBL_EPSILON bits high",
        );
    }

    #[test]
    fn a_header_equal_to_musls_has_no_difference() {
        if let Some(out) = mutated("stdio.h", "#include <features.h>", "#include <features.h>") {
            assert!(!out.lines().any(|l| l.starts_with("diff\t")), "{out}");
        }
    }

    #[test]
    fn swapped_members_of_a_tagless_structure_are_red() {
        red(
            "glob.h",
            "\tsize_t gl_pathc;\n\tchar **gl_pathv;",
            "\tchar **gl_pathv;\n\tsize_t gl_pathc;",
            "glob_t.gl_pathc off",
        );
    }

    #[test]
    fn swapped_members_of_siginfo_t_are_red() {
        red(
            "signal.h",
            "int si_signo, si_errno, si_code;",
            "int si_signo, si_code, si_errno;",
            "siginfo_t.si_errno off",
        );
    }

    #[test]
    fn a_changed_pri_string_is_red() {
        red(
            "inttypes.h",
            "#define PRIdFAST16 \"d\"",
            "#define PRIdFAST16 \"ld\"",
            "PRIdFAST16 expansion",
        );
    }

    #[test]
    fn a_changed_function_like_macro_is_red() {
        red(
            "sys/wait.h",
            "#define WEXITSTATUS(s) (((s) & 0xff00) >> 8)",
            "#define WEXITSTATUS(s) (((s) & 0x7f00) >> 8)",
            "WEXITSTATUS(0xff00)",
        );
    }

    #[test]
    fn a_changed_initialiser_is_red() {
        red(
            "pthread.h",
            "#define PTHREAD_MUTEX_INITIALIZER {{{0}}}",
            "#define PTHREAD_MUTEX_INITIALIZER {{{1}}}",
            "PTHREAD_MUTEX_INITIALIZER bytes",
        );
    }

    #[test]
    fn a_changed_variable_type_is_red() {
        red(
            "netinet/in.h",
            "extern const struct in6_addr in6addr_any, in6addr_loopback;",
            "extern struct in6_addr in6addr_any, in6addr_loopback;",
            "var in6addr_any",
        );
    }

    #[test]
    fn a_changed_prototype_is_red() {
        red(
            "sys/socket.h",
            "int listen (int, int);",
            "int listen (int, unsigned);",
            "fn listen",
        );
    }
}
