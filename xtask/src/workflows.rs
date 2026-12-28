// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Tests of the text of the workflows in `.github/workflows/` (docs/release.md).
//! The secrets of the release live in the environment `packages`, and only two
//! jobs of the release may name them: the one that signs holds the release
//! key, the one that makes the drafts holds the token. The jobs that run
//! the code of the packages hold neither. Until the owner has made the
//! environment and the series is published, the jobs that publish and sign
//! again do nothing and end green. No tool reads YAML here, so the tests read
//! the text: a job starts at a line of two spaces and a name under `jobs:`.
//! `packages-update.yml` (an update of packages without a new version of the
//! system) is held to the same rules as `release.yml`.

#![cfg(test)]

use std::collections::BTreeMap;

fn workflow(name: &str) -> String {
    let path = crate::root().join(".github/workflows").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn names() -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(crate::root().join(".github/workflows"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".yml"))
        .collect();
    found.sort();
    found
}

/// The jobs of a workflow: name to the text of the job.
fn jobs(text: &str) -> BTreeMap<String, String> {
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut inside = false;
    for line in text.lines() {
        if line == "jobs:" {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if !line.starts_with(' ') && !line.is_empty() {
            break;
        }
        if let Some(name) = line
            .strip_prefix("  ")
            .and_then(|l| l.strip_suffix(':'))
            .filter(|n| !n.starts_with(' ') && !n.starts_with('#') && !n.is_empty())
        {
            current = Some(name.to_string());
            found.insert(name.to_string(), String::new());
        } else if let Some(job) = &current {
            let entry = found.get_mut(job).unwrap();
            entry.push_str(line);
            entry.push('\n');
        }
    }
    found
}

/// The lines of the text that are not comments.
fn code(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

fn has_environment(job: &str) -> bool {
    code(job)
        .lines()
        .any(|l| l.trim() == "environment: packages")
}

fn secrets_named(job: &str) -> Vec<String> {
    let mut found = Vec::new();
    for name in ["PACKAGES_TOKEN", "RELEASE_SIGNING_KEY"] {
        if code(job).contains(name) {
            found.push(name.to_string());
        }
    }
    found
}

#[test]
fn no_workflow_passes_its_secrets_on_or_runs_with_the_secrets_of_a_pull_request() {
    for name in names() {
        let text = code(&workflow(&name));
        assert!(!text.contains("secrets: inherit"), "{name}");
        assert!(!text.contains("pull_request_target"), "{name}");
    }
}

#[test]
fn a_secret_of_the_release_is_named_only_in_a_job_of_the_environment_packages() {
    for name in names() {
        for (job, body) in jobs(&workflow(&name)) {
            if !secrets_named(&body).is_empty() {
                assert!(
                    has_environment(&body),
                    "{name}: {job} names a secret outside the environment packages"
                );
            }
        }
    }
}

#[test]
fn the_release_key_is_in_the_signing_job_and_the_token_in_the_draft_job_alone() {
    let release = jobs(&workflow("release.yml"));
    assert_eq!(
        release.keys().map(String::as_str).collect::<Vec<_>>(),
        ["build", "ci", "draft", "sign"]
    );
    assert_eq!(secrets_named(&release["sign"]), ["RELEASE_SIGNING_KEY"]);
    assert_eq!(secrets_named(&release["draft"]), ["PACKAGES_TOKEN"]);
    for job in ["ci", "build"] {
        assert!(secrets_named(&release[job]).is_empty(), "{job}");
        assert!(!has_environment(&release[job]), "{job}");
        assert!(!code(&release[job]).contains("secrets."), "{job}");
    }
    // The signing job builds nothing but xtask, before the key is written,
    // and removes the key whatever happens.
    let sign = code(&release["sign"]);
    let built = sign
        .find("cargo build --locked -p xtask")
        .expect("xtask is built");
    let written = sign
        .find("RELEASE_SIGNING_KEY: ${{")
        .expect("the key is read");
    assert!(built < written);
    assert!(sign.contains("if: always()") && sign.contains("rm -rf \"$RUNNER_TEMP/keys\""));
    assert!(!sign.contains("cache"), "a clean machine restores no cache");
    assert!(sign.contains("cargo build --locked -p xtask"));
    // Nothing the build job made reaches a shell of this job or any value in it: xtask
    // reads the files in their strict form before the key is there.
    assert!(
        sign.find("cargo xtask release-check")
            .expect("the files are checked")
            < written
    );
    for word in [
        "cat target",
        "$(<",
        "read ",
        "needs.build.outputs",
        "previous-serial",
        "source target",
        ". target",
    ] {
        assert!(
            !sign.contains(word),
            "the signing job must not use {word:?}"
        );
    }
    assert!(
        sign.contains("--serial-after"),
        "the serial is that of the published index"
    );
    assert!(!code(&release["draft"]).contains("needs.build.outputs"));
    assert!(
        !sign.contains("tools/build-"),
        "the signing job builds no package"
    );
    // The token is in the one step that makes the storage release.
    assert!(!code(&release["draft"]).contains("PACKAGES_TOKEN: ${{ secrets.RELEASE"));
}

#[test]
fn the_ci_job_of_the_release_is_called_with_no_secret() {
    let ci = &jobs(&workflow("release.yml"))["ci"];
    assert!(ci.contains("uses: ./.github/workflows/ci.yml"));
    assert!(!ci.contains("secrets"));
    assert!(!ci.contains("with:"));
    assert!(ci.contains("contents: read"));
}

/// The permissions of the block `permissions:` whose entries are indented by `indent` spaces.
fn permissions(text: &str, indent: usize) -> Vec<String> {
    let entry = " ".repeat(indent);
    code(text)
        .lines()
        .skip_while(|l| l.trim_end() != format!("{}permissions:", " ".repeat(indent - 2)))
        .skip(1)
        .take_while(|l| l.starts_with(&entry))
        .map(|l| l.trim().to_owned())
        .collect()
}

/// A called workflow gets no more than its caller grants: GitHub refuses to start a run whose
/// called workflow asks more (`startup_failure`, as at the tag v0.10.0).
#[test]
fn every_caller_of_ci_grants_what_ci_asks() {
    let asked = permissions(&workflow("ci.yml"), 2);
    assert!(asked.contains(&"actions: read".to_owned()), "{asked:?}");
    for file in ["release.yml", "packages-update.yml", "nightly.yml"] {
        let text = workflow(file);
        let ci = &jobs(&text)["ci"];
        assert!(ci.contains("uses: ./.github/workflows/ci.yml"), "{file}");
        // The permissions of the calling job, or of the workflow where the job names none.
        let mut granted = permissions(ci, 6);
        if granted.is_empty() {
            granted = permissions(&text, 2);
        }
        for p in &asked {
            assert!(
                granted.contains(p),
                "{file}: the job ci lacks {p}: {granted:?}"
            );
        }
    }
}

#[test]
fn the_dry_run_makes_no_draft_and_the_tag_makes_both() {
    let text = workflow("release.yml");
    assert!(code(&text).contains("workflow_dispatch:"));
    let release = jobs(&text);
    assert!(release["draft"].contains("if: github.event_name == 'push'"));
    assert!(release["draft"].contains("contents: write"));
    for job in ["ci", "build", "sign"] {
        assert!(!release[job].contains("contents: write"), "{job}");
        assert!(!release[job].contains("gh release create"), "{job}");
    }
    // A suffix is a pre-release, and its packages are not stored.
    assert!(release["draft"].contains("env.FINAL == 'true'"));
    assert!(release["draft"].contains("--prerelease"));
}

#[test]
fn the_build_job_refuses_a_series_it_would_build_as_new_by_mistake() {
    let build = &jobs(&workflow("release.yml"))["build"];
    assert!(build.contains("tools/pages.py previous"));
    assert!(
        build.contains("repos/stafeto/stafeto/releases"),
        "the records come from the release copy"
    );
    assert!(build.contains("cargo xtask release-build"));
    assert!(build.contains("timeout-minutes: 120"));
}

#[test]
fn the_update_of_packages_keeps_the_key_in_the_signing_job_and_the_token_in_the_draft_job_alone() {
    let update = jobs(&workflow("packages-update.yml"));
    assert_eq!(
        update.keys().map(String::as_str).collect::<Vec<_>>(),
        ["build", "ci", "draft", "sign", "trial"]
    );
    assert_eq!(secrets_named(&update["sign"]), ["RELEASE_SIGNING_KEY"]);
    assert_eq!(secrets_named(&update["draft"]), ["PACKAGES_TOKEN"]);
    assert!(has_environment(&update["sign"]) && has_environment(&update["draft"]));
    // The jobs that run the code of the packages, and the dry run, hold neither a secret nor an environment.
    for job in ["ci", "build", "trial"] {
        assert!(secrets_named(&update[job]).is_empty(), "{job}");
        assert!(!has_environment(&update[job]), "{job}");
        assert!(!code(&update[job]).contains("secrets."), "{job}");
    }
    let ci = &update["ci"];
    assert!(ci.contains("uses: ./.github/workflows/ci.yml"));
    assert!(!ci.contains("secrets") && !ci.contains("with:") && ci.contains("contents: read"));
    // The token is in the steps that call stafeto/packages, and the token of the run elsewhere.
    for step in steps(&update["draft"]) {
        if code(&step).contains("PACKAGES_TOKEN") {
            assert!(
                code(&step).contains("GH_TOKEN: ${{ secrets.PACKAGES_TOKEN }}"),
                "{step}"
            );
        }
    }
}

#[test]
fn the_signing_job_of_an_update_builds_only_xtask_and_removes_the_key() {
    let sign = code(&jobs(&workflow("packages-update.yml"))["sign"]);
    let built = sign
        .find("cargo build --locked -p xtask")
        .expect("xtask is built");
    let written = sign
        .find("RELEASE_SIGNING_KEY: ${{")
        .expect("the key is read");
    assert!(built < written);
    assert!(sign.contains("if: always()") && sign.contains("rm -rf \"$RUNNER_TEMP/keys\""));
    assert!(!sign.contains("cache"), "a clean machine restores no cache");
    assert!(
        !sign.contains("tools/build-"),
        "the signing job builds no package"
    );
    // The tag and every file of the artifact are read by xtask in their strict form before the key is there.
    let checked = sign
        .find("cargo xtask release-check --packages-only --tag")
        .expect("the files and the tag are checked");
    assert!(checked < written);
    for word in [
        "cat target",
        "$(<",
        "read ",
        "needs.build.outputs",
        "source target",
        ". target",
        "--trial",
    ] {
        assert!(
            !sign.contains(word),
            "the signing job must not use {word:?}"
        );
    }
    // The serial is that of the published index, and the repository is checked before it is packed.
    assert!(sign.contains("--serial-after"));
    assert!(sign.contains("--storage"));
    let checked = sign.find("repo --check --official --dir").expect("checked");
    assert!(checked > written);
    assert!(checked < sign.find("release-pack --packages-only --tag").unwrap());
    assert!(
        code(&jobs(&workflow("packages-update.yml"))["draft"])
            .contains("sha256sum --check SHA256SUMS")
    );
}

#[test]
fn the_update_starts_from_a_tag_and_a_dry_run_and_the_dry_run_has_no_key_and_no_draft() {
    let text = workflow("packages-update.yml");
    let all = jobs(&text);
    let on = code(&text);
    assert!(on.contains("tags: [\"v*-pkgs.*\"]") && on.contains("workflow_dispatch:"));
    for trigger in ["pull_request:", "schedule:", "release:", "branches:"] {
        assert!(!on.contains(trigger), "{trigger}");
    }
    // The tag makes the key and the drafts; the dry run makes neither.
    assert!(all["sign"].contains("if: github.event_name == 'push'"));
    assert!(all["draft"].contains("if: github.event_name == 'push'"));
    assert!(all["trial"].contains("if: github.event_name == 'workflow_dispatch'"));
    assert!(all["draft"].contains("contents: write"));
    for job in ["ci", "build", "sign", "trial"] {
        assert!(!all[job].contains("contents: write"), "{job}");
        assert!(!all[job].contains("gh release create"), "{job}");
    }
    let trial = code(&all["trial"]);
    assert!(trial.contains("--trial") && trial.contains("cargo xtask pkg-sign --dir"));
    assert!(!trial.contains("--key") && !trial.contains("--official"));
    assert!(trial.contains("release-pack --packages-only --trial"));
    assert!(trial.contains("packages-trial") && trial.contains("retention-days: 3"));
    assert!(code(&all["build"]).contains("--trial"));
}

#[test]
fn the_build_job_of_an_update_carries_from_the_newest_anchor_and_refuses_a_series_not_published() {
    let build = code(&jobs(&workflow("packages-update.yml"))["build"]);
    assert!(build.contains("tools/pages.py previous"));
    assert!(build.contains("repos/stafeto/stafeto/releases"));
    assert!(build.contains("test -n \"$flag\""));
    assert!(build.contains("cargo xtask release-build --packages-only"));
    assert!(build.contains("--previous \"anchor/$SERIES\""));
    assert!(build.contains("--tag \"$TAG\"") && build.contains("--trial"));
    assert!(!build.contains("--no-abi"));
    assert!(build.contains("timeout-minutes: 120"));
}

#[test]
fn the_draft_job_of_an_update_stops_before_any_draft_when_one_waits_or_the_name_is_taken() {
    let draft = code(&jobs(&workflow("packages-update.yml"))["draft"]);
    let at = |needle: &str| draft.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(at("tools/pages.py check-drafts") < at("gh release create"));
    assert!(
        at("gh release view \"$TAG-aarch64\" --repo stafeto/packages") < at("gh release create")
    );
    assert!(draft.contains("--draft --latest=false --verify-tag"));
    assert!(draft.contains("--repo stafeto/packages"));
    assert!(draft.contains("tools/pages.py new-files"));
    assert!(draft.contains("tools/release-notes.py --packages"));
}

#[test]
fn no_value_of_the_event_is_written_into_a_script_of_the_update() {
    let text = workflow("packages-update.yml");
    // The tag and the inputs reach a script through the environment of its step alone.
    for line in code(&text).lines() {
        if line.contains("github.ref_name") || line.contains("inputs.") {
            let trimmed = line.trim();
            assert!(
                trimmed.starts_with("TAG: ")
                    || trimmed.starts_with("SERIES_INPUT: ")
                    || trimmed.starts_with("EVENT: "),
                "{trimmed}"
            );
        }
    }
    for (name, job) in jobs(&text) {
        for step in steps(&job) {
            if let Some(at) = step.find("        run:") {
                assert!(
                    !step[at..].contains("${{"),
                    "{name}: an expression in a script:\n{step}"
                );
            }
        }
    }
}

#[test]
fn the_release_and_the_update_leave_each_others_tags_alone_and_share_one_queue() {
    let release = workflow("release.yml");
    let update = workflow("packages-update.yml");
    assert!(code(&release).contains("tags: [\"v*\", \"!v*-pkgs.*\"]"));
    assert!(code(&release).contains("--match 'v*' --exclude 'v*-pkgs.*'"));
    for text in [&release, &update] {
        let text = code(text);
        assert!(text.contains(
            "group: ${{ github.event_name == 'push' && 'release-pipeline' || format('dispatch-{0}', github.run_id) }}"
        ));
        assert!(text.contains("cancel-in-progress: false"));
    }
}

#[test]
fn the_token_check_is_started_by_hand_alone() {
    let text = code(&workflow("packages-token.yml"));
    assert!(text.contains("workflow_dispatch:"));
    for trigger in ["push:", "pull_request:", "schedule:", "release:"] {
        assert!(!text.contains(trigger), "{trigger}");
    }
    assert!(has_environment(&jobs(&text)["token"]));
    assert!(text.contains("gh release delete"));
}

/// The lines of the block `name: |` that follows `after` in the text.
fn block(text: &str, after: &str, name: &str) -> Vec<String> {
    let text = &text[text.find(after).unwrap_or_else(|| panic!("{after}"))..];
    let head = format!("{name}: |\n");
    let at = text.find(&head).unwrap_or_else(|| panic!("{name}")) + head.len();
    text[at..]
        .lines()
        .take_while(|l| l.starts_with("            "))
        .map(|l| l.trim().to_owned())
        .collect()
}

#[test]
fn the_cache_saved_on_main_is_the_one_the_build_of_ci_restores() {
    let ci = workflow("ci.yml");
    let text = workflow("build-cache.yml");
    let save = code(&jobs(&text)["save"]);
    assert!(code(&text).contains("branches: [\"main\"]"));
    // actions/cache finds an entry only under the list of paths it was saved with.
    let paths = block(&ci, "name: Restore caches", "path");
    assert_eq!(block(&save, "name: Look for the cache", "path"), paths);
    assert_eq!(block(&save, "name: Save the build cache", "path"), paths);
    // ci restores by this prefix, and the saved key starts with it.
    let prefix = block(&ci, "name: Restore caches", "restore-keys")[0].clone();
    assert!(save.contains(&format!("key: {prefix}")), "{prefix}");
    // The saved tree is built from nothing, and only when the key is new.
    assert!(save.contains("lookup-only: true"));
    assert_eq!(save.matches("actions/cache/restore@").count(), 1);
    for step in steps(&jobs(&text)["save"]) {
        if code(&step).contains("cargo ") || code(&step).contains("cache/save@") {
            assert!(
                code(&step).contains("if: steps.cache.outputs.cache-hit != 'true'"),
                "{step}"
            );
            assert!(!code(&step).contains("always()"), "{step}");
        }
    }
    // The stamps of the build scripts see the same build.
    for name in [
        "CARGO_INCREMENTAL",
        "CI_JOBS",
        "LLVM_VERSION",
        "QEMU_VERSION",
    ] {
        let line = |text: &str| {
            text.lines()
                .find(|l| l.starts_with(&format!("  {name}: ")))
                .map(str::to_owned)
        };
        assert!(line(&ci).is_some(), "{name}");
        assert_eq!(line(&ci), line(&text), "{name}");
    }
}

/// The setup action takes the versions of clang and QEMU from the environment
/// of the workflow that uses it: each names the same as `ci.yml`, that of
/// QEMU where the action builds it.
#[test]
fn every_workflow_with_the_setup_action_names_its_versions() {
    let version = |text: &str, name: &str| {
        text.lines()
            .find(|l| l.starts_with(&format!("  {name}: ")))
            .map(str::to_owned)
    };
    let ci = workflow("ci.yml");
    let mut users = 0;
    for file in names() {
        let text = workflow(&file);
        if !code(&text).contains("uses: ./.github/actions/setup") {
            continue;
        }
        users += 1;
        let mut needed = vec!["LLVM_VERSION"];
        if code(&text).contains("build-qemu: \"true\"") {
            needed.push("QEMU_VERSION");
        }
        for name in needed {
            assert!(version(&ci, name).is_some(), "{name}");
            assert_eq!(version(&text, name), version(&ci, name), "{file}: {name}");
        }
    }
    assert!(users > 1);
}

/// The steps of a job: the text of each, from its `- ` line on.
fn steps(job: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in job.lines() {
        if line.starts_with("      - ") {
            found.push(String::new());
        }
        if let Some(step) = found.last_mut() {
            step.push_str(line);
            step.push('\n');
        }
    }
    found
}

#[test]
fn every_action_is_pinned_by_the_commit_it_was_read_at() {
    let mut roots = vec![crate::root().join(".github/actions/setup/action.yml")];
    roots.extend(
        names()
            .iter()
            .map(|n| crate::root().join(".github/workflows").join(n)),
    );
    for path in roots {
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let Some(at) = line
                .trim()
                .strip_prefix("- uses: ")
                .or_else(|| line.trim().strip_prefix("uses: "))
            else {
                continue;
            };
            if at.starts_with("./") {
                continue;
            }
            let (name, pin) = at
                .split_once('@')
                .unwrap_or_else(|| panic!("{}: {at}", path.display()));
            let sha = pin.split_whitespace().next().unwrap();
            assert!(
                sha.len() == 40
                    && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    && pin.contains(" # v"),
                "{}: {name} is not pinned by a full commit with a version comment",
                path.display()
            );
        }
    }
}

#[test]
fn the_owner_is_told_to_guard_the_tags_and_main_before_a_secret_goes_into_the_environment() {
    // The environment lets in any run on a tag v*, and anyone with the right to write can set a
    // tag on a commit of a branch of theirs: the rulesets are what keeps the secrets safe.
    let text = std::fs::read_to_string(crate::root().join("docs/release.md")).unwrap();
    let at = |needle: &str| {
        text.find(needle)
            .unwrap_or_else(|| panic!("docs/release.md lacks {needle:?}"))
    };
    assert!(at("refs/tags/v*") < at("gh secret set RELEASE_SIGNING_KEY"));
    assert!(text.contains("\"type\": \"creation\"") && text.contains("refs/heads/main"));
    // Merging into main is the owner's alone: both rulesets restrict updates and let the admin role
    // bypass them, and the owner is asked to check that they are the only admin.
    assert_eq!(text.matches("{\"type\": \"update\"}").count(), 2);
    assert_eq!(text.matches("\"actor_id\": 5").count(), 2);
    assert!(text.contains("collaborators?permission=admin"));
    // The setting that keeps a published release as it is comes before the first secret too.
    assert!(at("Immutable releases") < at("gh secret set RELEASE_SIGNING_KEY"));
}

#[test]
fn a_manual_run_does_not_join_the_queue_of_the_tag_runs() {
    // A dispatch by anyone who may write would otherwise cancel the pending run of a tag.
    for name in ["release.yml", "packages-update.yml"] {
        let text = code(&workflow(name));
        let at = text
            .find("concurrency:")
            .unwrap_or_else(|| panic!("{name}"));
        let group = text[at..].lines().nth(1).unwrap().trim();
        assert!(
            group.contains("github.event_name == 'push' && 'release-pipeline'"),
            "{name}"
        );
        assert!(
            group.contains("format('dispatch-{0}', github.run_id)"),
            "{name}"
        );
        // The only literal name of the shared group is the one chosen for a push.
        assert_eq!(text.matches("release-pipeline").count(), 1, "{name}");
    }
}

#[test]
fn the_check_with_both_roots_is_in_the_dry_run_alone() {
    for name in names() {
        for (job, body) in jobs(&workflow(&name)) {
            let uses = code(&body).contains("--with-official");
            assert_eq!(
                uses,
                name == "packages-update.yml" && job == "trial",
                "{name}: {job}"
            );
        }
    }
}
