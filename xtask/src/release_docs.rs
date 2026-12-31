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
            notes_of_tree(),
        ]
    }

    /// The notes the documents are held to. A tree with a release version must have its own notes. A
    /// tree with a suffix (`0.8.0-pre.0`) has them once they are begun, and until then the notes of
    /// the newest release stand for it.
    fn notes_of_tree() -> String {
        let own = format!("docs/releases/{}.md", release_of_tree());
        if crate::root().join(&own).is_file() || !version_of_tree().contains('-') {
            return own;
        }
        let mut newest: Option<(Vec<u32>, String)> = None;
        for entry in std::fs::read_dir(crate::root().join("docs/releases")).expect("docs/releases")
        {
            let name = entry.expect("an entry of docs/releases").file_name();
            let name = name.to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".md") else {
                continue;
            };
            let parts: Option<Vec<u32>> = stem.split('.').map(|p| p.parse().ok()).collect();
            let Some(parts) = parts else { continue };
            if newest.as_ref().is_none_or(|(best, _)| parts > *best) {
                newest = Some((parts, format!("docs/releases/{name}")));
            }
        }
        newest.expect("docs/releases has no notes").1
    }

    /// The version of the tree as Cargo.toml has it.
    fn version_of_tree() -> String {
        let cargo = text_of("Cargo.toml");
        let line = cargo
            .lines()
            .find(|l| l.starts_with("version = \""))
            .expect("Cargo.toml has no version");
        line.trim_start_matches("version = \"")
            .trim_end_matches('"')
            .to_owned()
    }

    /// The version of the tree without its suffix: `0.7.0-pre.0` is the release `0.7.0`.
    fn release_of_tree() -> String {
        version_of_tree().split('-').next().unwrap().to_owned()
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
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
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

    /// The text of every source file of xtask, for the names a document quotes.
    fn xtask_sources() -> String {
        let mut all = String::new();
        for entry in std::fs::read_dir(crate::root().join("xtask/src")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                all.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
        all
    }

    /// The numbers that follow `before` in `text`, as written (`217,093`).
    fn numbers_after(text: &str, before: &str) -> Vec<String> {
        text.match_indices(before)
            .map(|(at, _)| {
                text[at + before.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == ',')
                    .collect::<String>()
            })
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The README and the status page give the recorded size of the kernel image, its rounded
    /// form in KiB, and the number of system calls of the ABI crate.
    #[test]
    fn the_kernel_numbers_are_the_tree() {
        let bytes = recorded_kernel_size();
        let size = grouped(bytes);
        let kib = ((bytes + 512) / 1024).to_string();
        let calls = format!("{} system calls", abi::Call::ALL.len());
        for doc in ["README.md", "docs/status.md"] {
            let text = flat(&text_of(doc));
            assert!(
                text.contains(&format!("{size} bytes")),
                "{doc} does not give the kernel image of kernel/size.txt: {size} bytes"
            );
            assert!(
                text.contains(&calls),
                "{doc} does not say {calls} (lib/abi `Call::ALL`)"
            );
            for rounded in numbers_after(&text, "microkernel of about ") {
                assert_eq!(
                    rounded, kib,
                    "{doc} says a kernel of about {rounded} KiB, and kernel/size.txt says {size} bytes ({kib} KiB)"
                );
            }
        }
    }

    /// The value of `pub const MAX_CPUS: usize = N;` in the boot information.
    fn max_cpus() -> u64 {
        let text = text_of("kboot/src/bootinfo.rs");
        text.lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("pub const MAX_CPUS: usize = ")?
                    .trim_end_matches(';')
                    .parse()
                    .ok()
            })
            .expect("kboot/src/bootinfo.rs has no MAX_CPUS")
    }

    /// The lines of a list of passing tests: no comments, no blank lines.
    fn listed(path: &str) -> u64 {
        text_of(path)
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .count() as u64
    }

    /// Facts the tree gives and both pages state: the CPUs the kernel supports, the tests of
    /// os-test and of the Open POSIX Test Suite that pass, and the owner's wording of real time.
    #[test]
    fn the_pages_state_the_facts_of_the_tree() {
        let cpus = format!("up to {} cpus", max_cpus());
        let open_posix = format!("{} of", grouped(listed("tests/open-posix/pass.txt")));
        let os_test = format!("{} of", grouped(listed("tests/os-test/basic-pass.txt")));
        for doc in ["README.md", "docs/status.md"] {
            let text = flat(&text_of(doc)).to_lowercase();
            for (what, needle) in [
                ("the CPUs of MAX_CPUS", &cpus),
                (
                    "the Open POSIX tests of tests/open-posix/pass.txt",
                    &open_posix,
                ),
                (
                    "the os-test tests of tests/os-test/basic-pass.txt",
                    &os_test,
                ),
                (
                    "the wording of real time",
                    &"soft real time with measured bounds".to_owned(),
                ),
            ] {
                assert!(
                    text.contains(needle.as_str()),
                    "{doc} lacks `{needle}` ({what})"
                );
            }
        }
    }

    /// The pairs `N of M` with N of three digits or more that two documents both state agree.
    /// The tree gives no total for them, so the failure names the documents.
    #[test]
    fn the_pages_agree_on_their_counts() {
        fn pairs(text: &str) -> Vec<(String, String)> {
            let words: Vec<&str> = text.split_whitespace().collect();
            let mut out = Vec::new();
            for w in words.windows(3) {
                let clean = |s: &str| {
                    s.trim_matches(|c: char| !c.is_ascii_digit() && c != ',')
                        .to_owned()
                };
                if w[1] == "of" && clean(w[0]).len() >= 5 && clean(w[2]).len() >= 5 {
                    out.push((clean(w[0]), clean(w[2])));
                }
            }
            out
        }
        let readme = pairs(&text_of("README.md"));
        let status = pairs(&text_of("docs/status.md"));
        for (n, m) in &readme {
            for (n2, m2) in &status {
                assert!(
                    n != n2 || m == m2,
                    "README.md says {n} of {m} and docs/status.md says {n2} of {m2}: edit the page that is out of date"
                );
            }
        }
    }

    /// The wording the owner fixed: no claim of hard real time, no claim that the network is as
    /// fast as or faster than Linux, in any form.
    #[test]
    fn real_time_and_speed_are_worded_as_decided() {
        let banned = [
            "faster than linux",
            "faster than a linux",
            "faster than the linux",
            "as fast as linux",
            "as fast as a linux",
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

    /// Every command line a document quotes in backticks or in a block names a command of xtask
    /// and, when the next word is a subcommand, one that xtask has.
    #[test]
    fn the_commands_of_the_documents_exist() {
        let main = text_of("xtask/src/main.rs");
        let sources = xtask_sources();
        for doc in documents() {
            let text = flat(&text_of(&doc));
            for (at, _) in text.match_indices("cargo xtask ") {
                let rest = &text[at + "cargo xtask ".len()..];
                let line: &str = rest.split(['`', '#', ';']).next().unwrap_or("");
                let mut words = line.split_whitespace();
                let name: String = words
                    .next()
                    .unwrap_or("")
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
                // The word after the name counts only inside the same backticks or on the same
                // line of a block, where it is an argument and not the next word of prose.
                let closed = rest.find('`').is_some_and(|b| rest[..b].trim() == name);
                if closed {
                    continue;
                }
                if let Some(sub) = words.next() {
                    let sub = sub.trim_matches(|c: char| c == ',' || c == '.');
                    let plain = !sub.is_empty()
                        && sub.chars().next().unwrap().is_ascii_lowercase()
                        && sub.chars().all(|c| c.is_ascii_lowercase() || c == '-');
                    if plain {
                        assert!(
                            sources.contains(&format!("\"{sub}\"")),
                            "{doc} quotes `cargo xtask {name} {sub}`, and xtask has no `{sub}`"
                        );
                    }
                }
            }
        }
    }

    /// Every relative link of the documents names a file or a directory of the tree.
    #[test]
    fn the_links_of_the_documents_resolve() {
        let mut docs = documents();
        docs.push("docs/layers.md".to_owned());
        docs.push("docs/data.md".to_owned());
        docs.push("docs/vpn.md".to_owned());
        docs.push("docs/vpn-bench.md".to_owned());
        docs.push("SECURITY.md".to_owned());
        for doc in docs {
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
        let notes = notes_of_tree();
        assert!(crate::root().join(&notes).is_file(), "{notes} is missing");
        assert!(
            text_of("README.md").contains(&notes),
            "README.md does not link {notes}"
        );
    }

    /// The section of `docs/release.md` that starts at the heading `## <title>`, up to the next one.
    fn release_section(title: &str) -> String {
        let text = text_of("docs/release.md");
        let head = format!("\n## {title}\n");
        let at = text
            .find(&head)
            .unwrap_or_else(|| panic!("docs/release.md has no section {title:?}"));
        let rest = &text[at + head.len()..];
        rest[..rest.find("\n## ").unwrap_or(rest.len())].to_owned()
    }

    #[test]
    fn the_procedure_of_a_release_names_the_local_chain_in_order() {
        let section = release_section("How a release goes");
        // The commands of the chain, each after the one before it.
        let steps = [
            "cargo xtask abi --freeze",
            "git tag -a",
            "stafeto-sign release",
            "repo --check --official --remote",
            "release-0.N",
            "published-serial.txt",
            "AMI",
        ];
        let mut from = 0;
        for step in steps {
            let at = section[from..].find(step).unwrap_or_else(|| {
                panic!("`How a release goes` lacks {step:?} after offset {from}")
            });
            from += at + step.len();
        }
        // The programs of the chain are files of the tree, and the page of the owner's setup names them.
        // The program of the chain is a file of the tree, and the page of the owner's setup names it.
        for tool in [
            "tools/sign/stafeto-sign",
            "tools/sign/org.stafeto.resign.plist",
        ] {
            assert!(crate::root().join(tool).is_file(), "{tool}");
            assert!(text_of("docs/release-local.md").contains(tool), "{tool}");
        }
        // The programs of the earlier design (hidden users, a mirror, a pinned xtask) are gone.
        for gone in [
            "tools/sign/stafeto-build",
            "tools/sign/make-signer.sh",
            "tools/sign/sudoers.example",
        ] {
            assert!(!crate::root().join(gone).exists(), "{gone}");
        }
        let guide = text_of("docs/release-local.md");
        assert!(guide.contains("stafeto-sign check"));
        for word in [
            "_stafetosign",
            "_stafetobuild",
            "NOPASSWD",
            "XTASK_SHA256",
            "make-signer",
        ] {
            assert!(!guide.contains(word), "{word}");
        }
        // The dry run of the procedure is the one the setup page has.
        let dry = release_section("The dry run");
        assert!(dry.contains("tools/sign/stafeto-sign --dry-run release"));
        assert!(text_of("docs/release-local.md").contains("stafeto-sign --dry-run release"));
    }

    /// The signed package files take the place of the development ones in every image a
    /// release carries: the two of QEMU and the one of the Raspberry Pi 5.
    #[test]
    fn every_image_of_a_release_is_repacked_before_the_archives_are_made() {
        for path in ["tools/sign/stafeto-sign", ".github/workflows/release.yml"] {
            let text = text_of(path);
            let at = |needle: &str| {
                text.find(needle)
                    .unwrap_or_else(|| panic!("{path} lacks {needle:?}"))
            };
            let pack = text.rfind("release-pack").expect("release-pack");
            for image in ["boot-base.img", "boot-full.img", "pi5/stafeto-initrd.img"] {
                let repack = text
                    .lines()
                    .find(|l| l.contains("image-repack") && l.contains(image))
                    .unwrap_or_else(|| panic!("{path} does not repack {image}"));
                assert!(at(repack) < pack, "{path}: {image}");
            }
        }
    }

    /// The part of `stafeto-sign` that reads the key file, run by bash on files of the test.
    fn parse_key(text: &str) -> (bool, String) {
        let script =
            std::fs::read_to_string(crate::root().join("tools/sign/stafeto-sign")).unwrap();
        let begin = script.find("# BEGIN r2-key-parser").unwrap();
        let end = script.find("# END r2-key-parser").unwrap();
        let file = std::env::temp_dir().join(format!("stafeto-r2-key-{}", std::process::id()));
        std::fs::write(&file, text).unwrap();
        let program = format!(
            "set -eu\ndie() {{ echo \"$*\" >&2; exit 1; }}\n{}\nparse_r2_key '{}'\necho \"$R2_ID:$R2_SECRET\"\n",
            &script[begin..end],
            file.display()
        );
        let out = std::process::Command::new("bash")
            .args(["-c", &program])
            .output()
            .unwrap();
        std::fs::remove_file(&file).unwrap();
        let text = String::from_utf8_lossy(if out.status.success() {
            &out.stdout
        } else {
            &out.stderr
        })
        .trim()
        .to_string();
        (out.status.success(), text)
    }

    #[test]
    fn the_signer_reads_the_key_file_of_two_lines_and_refuses_the_others() {
        let ok = parse_key("AWS_ACCESS_KEY_ID=abc123\nAWS_SECRET_ACCESS_KEY=s3cr/et+key=\n");
        assert_eq!(ok, (true, "abc123:s3cr/et+key=".to_string()));
        // The order of the lines does not matter.
        assert!(parse_key("AWS_SECRET_ACCESS_KEY=b\nAWS_ACCESS_KEY_ID=a\n").0);
        for bad in [
            "AWS_ACCESS_KEY_ID=a\n",
            "AWS_SECRET_ACCESS_KEY=b\n",
            "AWS_ACCESS_KEY_ID=a\nAWS_ACCESS_KEY_ID=c\nAWS_SECRET_ACCESS_KEY=b\n",
            "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=b\n",
            "AWS_ACCESS_KEY_ID=a b\nAWS_SECRET_ACCESS_KEY=b\n",
            "AWS_ACCESS_KEY_ID=a\nAWS_SECRET_ACCESS_KEY=$(id)\n",
        ] {
            let (ok, message) = parse_key(bad);
            assert!(!ok, "{bad:?}");
            // The refusal names no value of the key.
            assert!(!message.contains("$(id)"), "{message}");
        }
    }

    #[test]
    fn the_signer_has_no_profile_and_runs_as_the_owner_from_a_worktree() {
        let script = text_of("tools/sign/stafeto-sign");
        let example = text_of("tools/sign/stafeto-sign.conf.example");
        let page = text_of("docs/release-local.md");
        let plist = text_of("tools/sign/org.stafeto.resign.plist");
        assert!(script.contains("R2_KEY_FILE=$HOME/.config/cloudflare-agent/releases-r2"));
        assert!(script.contains("RELEASE_KEY=$HOME/.config/stafeto/release-key"));
        assert!(script.contains("CONF=${STAFETO_SIGN_CONF:-$HOME/.config/stafeto/sign.conf}"));
        assert!(script.contains("AWS_CONFIG_FILE=/dev/null"));
        assert!(script.contains("AWS_SHARED_CREDENTIALS_FILE=/dev/null"));
        assert!(script.contains("RELEASES_BUCKET=stafeto-releases"));
        assert!(script.contains("worktree add"));
        assert!(!script.contains("AWS_PROFILE="));
        assert!(!script.contains("XTASK_SHA256"));
        assert!(!script.contains("root_only"));
        assert!(example.contains("R2_KEY_FILE") && example.contains("RELEASE_KEY"));
        assert!(!page.contains("aws configure"));
        assert!(page.contains("~/.config/cloudflare-agent/releases-r2"));
        assert!(page.contains("~/.config/stafeto/release-key"));
        // The safeguards of the release are in the script, in the order of the upload.
        assert!(script.contains("repo --check --official"));
        assert!(script.contains("the tag $tag is not in $SRC_REPO"));
        assert!(script.contains("has changes"));
        assert!(script.contains("the INDEX names series"));
        let files_first = script.find("--exclude INDEX --exclude INDEX.sig").unwrap();
        let index_last = script
            .find("for name in revoked revoked.sig INDEX.sig INDEX")
            .unwrap();
        assert!(files_first < index_last);
        // The weekly job is a LaunchAgent of the owner's user.
        assert!(plist.contains("__HOME__/.local/libexec/stafeto-sign"));
        assert!(!plist.contains("UserName") && !plist.contains("LaunchDaemons"));
        assert!(page.contains("~/Library/LaunchAgents"));
        // The script is valid bash.
        let status = std::process::Command::new("bash")
            .args(["-n", "tools/sign/stafeto-sign"])
            .current_dir(crate::root())
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn the_procedure_names_the_one_setting_of_the_package_host() {
        let section = release_section("The package host");
        assert!(section.contains("packages/host.txt"));
        assert!(section.contains("tools/pkg_host.py"));
        let setting = text_of("packages/host.txt");
        assert!(
            section.contains(setting.trim()),
            "the page names the address of the setting"
        );
    }
}
