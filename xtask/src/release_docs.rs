// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The documents a reader meets first: `README.md`, `docs/status.md` and the notes of the version
//! in `docs/releases/`. The host tests here keep what they state about the tree true: the size of
//! the kernel image, the number of system calls, the commands of `cargo xtask` they name, the
//! relative links, the table of documents and the map of directories of the README, the wording of
//! real time and of speed, and the figures the README and the status page share. They run with
//! `cargo test -p xtask release_docs`, in the group `host` of `ci`, and the list of what is checked
//! before a tag (`docs/release.md`, "Before the tag") names them.

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// The documents of the first reader, relative to the root of the tree.
    fn documents() -> Vec<String> {
        vec![
            "README.md".to_owned(),
            "docs/status.md".to_owned(),
            format!("docs/releases/{}.md", release_of_tree()),
        ]
    }

    /// The version of the tree without its suffix: `0.7.0-pre.0` is the release `0.7.0`.
    fn release_of_tree() -> String {
        let cargo = text_of("Cargo.toml");
        let line = cargo
            .lines()
            .find(|l| l.starts_with("version = \""))
            .expect("Cargo.toml has no version");
        let version = line
            .trim_start_matches("version = \"")
            .trim_end_matches('"');
        version.split('-').next().unwrap().to_owned()
    }

    /// The text with every run of white space (a line break of a wrapped paragraph included) as one space.
    fn flat(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn text_of(path: &str) -> String {
        let file = crate::root().join(path);
        std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
    }

    /// A number with its thousands separators: 217093 is `217,093`.
    fn grouped(n: u64) -> String {
        let digits = n.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i) % 3 == 0 {
                out.push(',');
            }
            out.push(c);
        }
        out
    }

    /// The kernel image size that `kernel/size.txt` records.
    fn recorded_kernel_size() -> u64 {
        text_of("kernel/size.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .find_map(|l| {
                let mut words = l.split_whitespace();
                (words.next() == Some("stafeto")).then(|| words.next()?.parse().ok())?
            })
            .expect("kernel/size.txt has no line `stafeto <bytes>`")
    }

    /// The README and the status page give the recorded size of the kernel image, and the number
    /// of system calls of the ABI crate.
    #[test]
    fn the_kernel_numbers_are_the_tree() {
        let size = grouped(recorded_kernel_size());
        let calls = format!("{} system calls", abi::Call::ALL.len());
        for doc in ["README.md", "docs/status.md"] {
            let text = text_of(doc);
            assert!(
                text.contains(&format!("{size} bytes")),
                "{doc} does not give the kernel image of kernel/size.txt: {size} bytes"
            );
            assert!(
                text.contains(&calls),
                "{doc} does not say {calls} (lib/abi `Call::ALL`)"
            );
        }
    }

    /// Figures that the README and the status page both state, and that the notes of the version
    /// state too where they are marked: a figure changed in one place and not in the other fails.
    #[test]
    fn the_shared_figures_agree() {
        let both: &[&str] = &[
            "soft real time with measured bounds",
            "up to 8 CPUs",
            "1,184 of 1,187",
            "1,986 of 2,036",
            "103 of the 112",
            "1,035",
            "4.69 s",
            "8.3 s",
            "55 ms",
            "90 ms",
            "0.35 to 0.39 s",
            "0.43 to 0.47 s",
            "t4g.small",
            "3 December 2026",
        ];
        let readme = flat(&text_of("README.md"));
        let status = flat(&text_of("docs/status.md"));
        for fact in both {
            // The status page spells the rows of the layers in its own words: a figure counts
            // when either spelling stands in both documents.
            let in_readme = readme.to_lowercase().contains(&fact.to_lowercase());
            let in_status = status.to_lowercase().contains(&fact.to_lowercase());
            assert!(in_readme, "README.md lacks `{fact}`");
            assert!(in_status, "docs/status.md lacks `{fact}`");
        }
        let notes = flat(&text_of(&format!("docs/releases/{}.md", release_of_tree())));
        for fact in ["4.69 s", "8.3 s", "soft real time with measured bounds"] {
            assert!(
                notes.contains(fact),
                "the notes of the release lack `{fact}`"
            );
        }
    }

    /// The wording the owner fixed: no claim of hard real time, no claim that the network is as
    /// fast as or faster than Linux.
    #[test]
    fn real_time_and_speed_are_worded_as_decided() {
        let banned = [
            "faster than linux",
            "as fast as linux",
            "not slower than linux",
            "no slower than linux",
            "hard real-time system",
        ];
        for doc in documents() {
            let text = flat(&text_of(&doc)).to_lowercase();
            for phrase in banned {
                assert!(!text.contains(phrase), "{doc} says `{phrase}`");
            }
            let mut from = 0;
            while let Some(at) = text[from..].find("hard real time") {
                let at = from + at;
                assert!(
                    text[..at].ends_with("no ")
                        || text[..at].ends_with("claims no ")
                        || text[..at].ends_with("no claim of "),
                    "{doc} says `hard real time` without a denial before it: {}",
                    &text[at.saturating_sub(40)..(at + 40).min(text.len())]
                );
                from = at + 1;
            }
        }
    }

    /// Every `cargo xtask <name>` of the documents is a command xtask knows.
    #[test]
    fn the_commands_of_the_documents_exist() {
        let main = text_of("xtask/src/main.rs");
        for doc in documents() {
            let text = text_of(&doc);
            for (at, _) in text.match_indices("cargo xtask ") {
                let name: String = text[at + "cargo xtask ".len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                    .collect();
                if name.is_empty() {
                    continue;
                }
                assert!(
                    main.contains(&format!("Some(\"{name}\")")),
                    "{doc} names `cargo xtask {name}`, which xtask does not have"
                );
            }
        }
    }

    /// Every relative link of the documents names a file or a directory of the tree.
    #[test]
    fn the_links_of_the_documents_resolve() {
        for doc in documents() {
            let text = text_of(&doc);
            let dir = Path::new(&doc).parent().unwrap().to_owned();
            for (at, _) in text.match_indices("](") {
                let rest = &text[at + 2..];
                let Some(end) = rest.find(')') else { continue };
                let target = rest[..end].split_whitespace().next().unwrap_or("");
                let path = target.split('#').next().unwrap_or("");
                if path.is_empty() || path.contains("://") || path.starts_with("mailto:") {
                    continue;
                }
                let file: PathBuf = crate::root().join(&dir).join(path);
                assert!(
                    file.exists(),
                    "{doc} links `{target}`, which is not in the tree"
                );
            }
        }
    }

    /// The README lists every page of `docs/` and every directory of the tree.
    #[test]
    fn the_readme_lists_the_pages_and_the_directories() {
        let readme = text_of("README.md");
        let root = crate::root();
        for entry in std::fs::read_dir(root.join("docs")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".md") {
                assert!(
                    readme.contains(&format!("docs/{name}")),
                    "README.md does not list docs/{name}"
                );
            }
        }
        for entry in std::fs::read_dir(&root).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if !entry.file_type().unwrap().is_dir() || name.starts_with('.') || name == "target" {
                continue;
            }
            assert!(
                readme.contains(&format!("| `{name}/` |")),
                "the map of directories in README.md lacks `{name}/`"
            );
        }
    }

    /// The notes of the version exist and the README points to them.
    #[test]
    fn the_notes_of_the_version_are_linked() {
        let notes = format!("docs/releases/{}.md", release_of_tree());
        assert!(crate::root().join(&notes).is_file(), "{notes} is missing");
        assert!(
            text_of("README.md").contains(&notes),
            "README.md does not link {notes}"
        );
    }
}
