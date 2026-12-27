// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines init writes to the console on its own account, and the one
//! filter for them. A line about the overruns of a time budget comes when a
//! budget runs out, whatever command is on the console then, so every row
//! that compares what a command printed takes these lines out first.

/// Whether `line` is a whole line of init about the overruns of a budget,
/// in one of the two forms of `services/init/src/serve.rs`:
///
/// - `init: NAME budget THREAD: at least N overruns, at least M in all`,
///   with `, kernel counts K` when init could read the kernel's count;
/// - the same with `; next line at T in all, the count is on the status
///   page` at its end.
///
/// The forms are matched whole: a line a command wrote is told from init's
/// even when it starts the same way.
pub fn budget_line(line: &str) -> bool {
    let line = line.trim_end();
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let word = |s: &str| !s.is_empty() && !s.contains(' ');
    let line = match line.strip_suffix(" in all, the count is on the status page") {
        Some(rest) => match rest.rsplit_once("; next line at ") {
            Some((rest, next)) if number(next) => rest,
            _ => return false,
        },
        None => line,
    };
    let Some((name, rest)) = line
        .strip_prefix("init: ")
        .and_then(|r| r.split_once(" budget "))
    else {
        return false;
    };
    let Some((thread, rest)) = rest.split_once(": at least ") else {
        return false;
    };
    let Some((since, rest)) = rest.split_once(" overruns, at least ") else {
        return false;
    };
    let counted = match rest.split_once(" in all, kernel counts ") {
        Some((all, kernel)) => number(all) && number(kernel),
        None => rest.strip_suffix(" in all").is_some_and(number),
    };
    word(name) && word(thread) && number(since) && counted
}

/// `lines` without the lines of init and without those `also` names. The
/// console's driver ends a line a program has begun when a line of the log
/// waits, and writes the begun line again after it: the second copy is
/// dropped with the line between them, and only there, so that two equal
/// lines with nothing between them both stay.
pub fn without_also(lines: &[String], also: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut split = false;
    for line in lines {
        if budget_line(line) || also(line) {
            split = true;
            continue;
        }
        let again = split && !line.is_empty() && out.last() == Some(line);
        if !again {
            out.push(line.clone());
        }
        split = false;
    }
    out
}

/// `lines` without the lines of init (`without_also`).
pub fn without(lines: &[String]) -> Vec<String> {
    without_also(lines, |_| false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form of a line every few seconds at most.
    const PLAIN: &str = "init: ramfs budget serve: at least 9 overruns, at least 10 in all, \
                         kernel counts 10";
    /// The form of a line at each power of ten.
    const DECADES: &str = "init: uart budget serve: at least 90 overruns, at least 100 in all, \
                           kernel counts 100; next line at 1000 in all, the count is on the status \
                           page";

    fn lines(of: &[&str]) -> Vec<String> {
        of.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn both_forms_of_the_line_are_init_s() {
        assert!(budget_line(PLAIN));
        assert!(budget_line(DECADES));
        assert!(budget_line(&format!("{DECADES}\r\n")));
        assert!(budget_line(
            "init: pipe budget serve: at least 1 overruns, at least 1 in all"
        ));
        assert!(budget_line(
            "init: pipe budget serve: at least 1 overruns, at least 1 in all; next line at 10 in \
             all, the count is on the status page"
        ));
    }

    #[test]
    fn a_foreign_line_is_no_line_of_init() {
        for line in [
            "a-gone",
            "init: busybox-probe ended: exit code 0, not restarted",
            "init: ramfs budget serve: at least 9 overruns",
            "init: ramfs budget serve: at least x overruns, at least 10 in all",
            &format!("{PLAIN} and more"),
            &format!("echo {PLAIN}"),
            &format!("{PLAIN}{PLAIN}"),
            "init: ramfs budget serve: at least 9 overruns, at least 10 in all; next line at \
             soon in all, the count is on the status page",
            "rp1: link status 0x000000init: pipe budget serve: at least 9 overruns, at least \
             10 in all",
        ] {
            assert!(!budget_line(line), "{line}");
        }
    }

    #[test]
    fn init_s_lines_go_and_every_other_line_stays() {
        assert_eq!(
            without(&lines(&[PLAIN, "a", DECADES, "b", "stray", PLAIN])),
            lines(&["a", "b", "stray"])
        );
        // The line written again after init's goes with it; a line that stands
        // twice on its own stays, as an empty line does.
        assert_eq!(
            without(&lines(&["a", PLAIN, "a", "b", "b", "", PLAIN, ""])),
            lines(&["a", "b", "b", "", ""])
        );
    }

    /// A row that compares a command's output passes with init's lines of
    /// both forms in it and still fails on a line of anyone else.
    #[test]
    fn the_ash_row_takes_init_s_lines_and_fails_on_a_foreign_one() {
        let mut said = vec!["shell-ready".to_owned()];
        said.extend(crate::ASH_NAMES_OUTPUT.map(str::to_owned));
        said.insert(3, DECADES.to_owned());
        said.insert(1, PLAIN.to_owned());
        assert_eq!(crate::expect_ash_names(&said), Ok(()));
        said.insert(2, "stray: a line".to_owned());
        assert!(crate::expect_ash_names(&said).is_err());
    }
}
