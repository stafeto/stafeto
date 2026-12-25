// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! When a deliberate break counts as caught: the judge that the break aims at refuses the run.
//! A failed build, a start of QEMU that failed and an earlier step of the run say nothing about
//! the break, and a run that passes is a break that is not caught.

use std::process::Output;

/// The verdict of a probe on a build with a break. It is caught when the probe fails with `words`
/// in its error, which name the check the break is meant for.
pub fn probe(result: Result<(), String>, what: &str, words: &str) -> Result<String, String> {
    match result {
        Err(e) if e.contains(words) => Ok(e),
        Err(e) => Err(format!(
            "{what}: not caught, the run failed away from its check ({words:?}): {e}"
        )),
        Ok(()) => Err(format!("{what}: not caught, the probe passed")),
    }
}

/// Runs the one host test `test` of the package and features that `cargo_args` name (the
/// arguments of `cargo test` before `--`) and judges it by `host_judge`.
pub fn host_break(cargo_args: &[&str], test: &str, words: &str) -> Result<(), String> {
    let out = crate::cargo()
        .current_dir(crate::root())
        .arg("test")
        .args(cargo_args)
        .args(["--", "--exact", test])
        .output()
        .map_err(|e| format!("cargo test: {e}"))?;
    host_judge(&out, &cargo_args.join(" "), test, words)
}

/// The verdict of one host test on a build with a break: caught when the test `test` ran and
/// failed with `words` in what it printed. A test process that died holds its message on stderr;
/// it ran that one test alone. A failed build, a test that passes and a name that no test has
/// are errors.
pub fn host_judge(out: &Output, what: &str, test: &str, words: &str) -> Result<(), String> {
    if out.status.success() {
        return Err(format!(
            "{what}: not caught, the test {test} passed or does not exist"
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let head = format!("---- {test} stdout ----");
    if let Some(at) = stdout.find(&head) {
        let section = &stdout[at + head.len()..];
        let end = [section.find("\n---- "), section.find("\nfailures:")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(section.len());
        let section = &section[..end];
        return if section.contains(words) {
            Ok(())
        } else {
            Err(format!(
                "{what}: not caught, {test} failed without {words:?}: {}",
                section.trim()
            ))
        };
    }
    let died = stdout.lines().any(|l| l == "running 1 test")
        && !stdout.contains("test result:")
        && !stderr.contains("(never executed)")
        && stderr.lines().any(|l| l.starts_with("error: test failed"));
    if died && (stderr.contains(words) || stdout.contains(words)) {
        return Ok(());
    }
    let tail: Vec<&str> = stderr.lines().rev().take(8).collect();
    Err(format!(
        "{what}: not caught, {test} did not fail with {words:?}: {}",
        tail.into_iter().rev().collect::<Vec<_>>().join(" / ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn output(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn a_probe_that_fails_at_its_check_is_a_catch() {
        let refused = Err("the victim waited 900 us: over 800".into());
        assert!(probe(refused, "a break", "the victim waited").is_ok());
    }

    #[test]
    fn a_probe_that_fails_at_another_check_is_not_a_catch() {
        let other = Err("the probe did not run its hog on CPU 1".into());
        assert!(probe(other, "a break", "the victim waited").is_err());
    }

    fn failed(test: &str, message: &str) -> Output {
        let stdout = format!(
            "running 1 test\ntest {test} ... FAILED\n\nfailures:\n\n---- {test} stdout ----\npanicked at x.rs:1:1:\n{message}\n\n\nfailures:\n    {test}\n\ntest result: FAILED."
        );
        output(101, &stdout, "error: test failed, to rerun pass `--lib`\n")
    }

    #[test]
    fn the_named_test_that_fails_for_its_reason_is_a_catch() {
        let out = failed("a::tests::t", "the queue lost an entry");
        assert!(host_judge(&out, "b", "a::tests::t", "lost an entry").is_ok());
    }

    #[test]
    fn another_reason_another_test_and_a_build_error_are_refused() {
        let out = failed("a::tests::t", "index out of bounds");
        let e = host_judge(&out, "b", "a::tests::t", "lost an entry").unwrap_err();
        assert!(e.contains("failed without"), "{e}");
        let out = failed("a::tests::other", "the queue lost an entry");
        let e = host_judge(&out, "b", "a::tests::t", "lost an entry").unwrap_err();
        assert!(e.contains("did not fail"), "{e}");
        let out = output(101, "", "error: could not compile `kcore` (lib test)\n");
        let e = host_judge(&out, "b", "a::tests::t", "lost an entry").unwrap_err();
        assert!(e.contains("did not fail"), "{e}");
    }

    #[test]
    fn a_test_that_passes_or_is_missing_is_not_a_catch() {
        let out = output(0, "running 0 tests\n\ntest result: ok. 0 passed", "");
        let e = host_judge(&out, "b", "a::tests::t", "words").unwrap_err();
        assert!(e.contains("passed or does not exist"), "{e}");
    }

    #[test]
    fn a_test_process_that_died_with_the_reason_is_a_catch() {
        let out = output(
            101,
            "running 1 test\n",
            "panicked at x.rs:1:1:\nmisaligned pointer\nerror: test failed, to rerun pass `--lib`\n",
        );
        assert!(host_judge(&out, "b", "a::tests::t", "misaligned pointer").is_ok());
        assert!(host_judge(&out, "b", "a::tests::t", "lost an entry").is_err());
    }
}
