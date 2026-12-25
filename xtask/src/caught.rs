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

/// The host tests of a package with a break. It is caught when the tests were built and one of
/// them failed, or their process died in a test. A test binary that cargo could not start
/// (`never executed`) ran no test.
pub fn host_tests(out: &Output, what: &str) -> Result<(), String> {
    if out.status.success() {
        return Err(format!("{what}: not caught, the host tests passed"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let started = !stderr.contains("(never executed)");
    if stdout.lines().any(|l| l.starts_with("test result: FAILED"))
        || started && stderr.lines().any(|l| l.starts_with("error: test failed"))
    {
        return Ok(());
    }
    let tail: Vec<&str> = stderr.lines().rev().take(5).collect();
    Err(format!(
        "{what}: not caught, the run failed before a test did: {}",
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
    fn a_break_that_changes_nothing_is_not_caught() {
        let e = probe(Ok(()), "a harmless break", "the victim waited").unwrap_err();
        assert!(e.contains("not caught, the probe passed"), "{e}");
        let e = host_tests(&output(0, "test result: ok. 3 passed", ""), "harmless").unwrap_err();
        assert!(e.contains("not caught, the host tests passed"), "{e}");
    }

    #[test]
    fn a_build_error_is_not_a_catch() {
        let built = Err("\"cargo\" \"build\" failed: exit status: 101".into());
        let e = probe(built, "a break", "the victim waited").unwrap_err();
        assert!(e.contains("not caught"), "{e}");
        let out = output(101, "", "error: could not compile `kcore` (lib test)\n");
        let e = host_tests(&out, "a break").unwrap_err();
        assert!(e.contains("before a test did"), "{e}");
    }

    #[test]
    fn a_test_binary_that_never_ran_is_not_a_catch() {
        let stderr = "error: test failed, to rerun pass `--lib`\n\nCaused by:\n  could not execute process `deps/kcore-1` (never executed)\n";
        let e = host_tests(&output(101, "", stderr), "a break").unwrap_err();
        assert!(e.contains("before a test did"), "{e}");
    }

    #[test]
    fn a_probe_that_fails_at_another_check_is_not_a_catch() {
        let other = Err("the probe did not run its hog on CPU 1".into());
        assert!(probe(other, "a break", "the victim waited").is_err());
    }

    #[test]
    fn a_failed_host_test_and_a_dead_test_process_are_catches() {
        let failed = output(101, "test result: FAILED. 2 passed; 1 failed", "");
        assert!(host_tests(&failed, "a break").is_ok());
        let died = output(101, "", "error: test failed, to rerun pass `--lib`\n");
        assert!(host_tests(&died, "a break").is_ok());
    }
}
