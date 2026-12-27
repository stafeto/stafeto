// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines init writes to the console on its own account, and the one
//! filter for them. A line about the overruns of a time budget comes when a
//! budget runs out, whatever command is on the console then, so every row
//! that compares what a command printed takes these lines out first.

/// Whether `line` is a whole line of init about the overruns of a budget,
/// in one of the forms of `services/init/src/serve.rs`:
///
/// - `init: NAME budget THREAD: at least N overruns, at least M in all`,
///   with `, kernel counts K` when init could read the kernel's count (the
///   images with `probe-overrun-lines`);
/// - the two lines of a long spell (`spell_line`).
///
/// The forms are matched whole: a line a command wrote is told from init's
/// even when it starts the same way.
pub fn budget_line(line: &str) -> bool {
    if spell_line(line) {
        return true;
    }
    let Some((since, rest)) =
        said(line, ": at least ").and_then(|r| r.split_once(" overruns, at least "))
    else {
        return false;
    };
    let counted = match rest.split_once(" in all, kernel counts ") {
        Some((all, kernel)) => number(all) && number(kernel),
        None => rest.strip_suffix(" in all").is_some_and(number),
    };
    number(since) && counted
}

/// Whether `line` is one of the two lines about a long spell of overruns,
/// which an image that ships writes:
///
/// - `init: NAME budget THREAD: overrunning for S s, at least N overruns in
///   that time, M in all`, with `, K earlier spells not reported` at its end
///   when lines of spells were left out;
/// - `init: NAME budget THREAD: overrun ended after S s, at least M in all`.
pub fn spell_line(line: &str) -> bool {
    if let Some(r) = said(line, ": overrunning for ") {
        let r = match r.strip_suffix(" earlier spells not reported") {
            Some(r) => match r.rsplit_once(", ") {
                Some((r, untold)) if number(untold) => r,
                _ => return false,
            },
            None => r,
        };
        return r
            .split_once(" s, at least ")
            .and_then(|(s, r)| Some((s, r.split_once(" overruns in that time, ")?)))
            .is_some_and(|(s, (n, all))| {
                number(s) && number(n) && all.strip_suffix(" in all").is_some_and(number)
            });
    }
    said(line, ": overrun ended after ")
        .and_then(|r| r.split_once(" s, at least "))
        .is_some_and(|(s, all)| number(s) && all.strip_suffix(" in all").is_some_and(number))
}

fn number(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// What stands after `init: NAME budget THREAD` and `mark` in `line`.
fn said<'a>(line: &'a str, mark: &str) -> Option<&'a str> {
    let word = |s: &str| !s.is_empty() && !s.contains(' ');
    let (name, rest) = line
        .trim_end()
        .strip_prefix("init: ")?
        .split_once(" budget ")?;
    let (thread, rest) = rest.split_once(mark)?;
    (word(name) && word(thread)).then_some(rest)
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
    /// The two forms of a long spell.
    const BEGAN: &str = "init: datafs budget serve: overrunning for 60 s, at least 3100 overruns \
                         in that time, 3200 in all";
    const ENDED: &str = "init: datafs budget serve: overrun ended after 130 s, at least 9000 in \
                         all";

    fn lines(of: &[&str]) -> Vec<String> {
        of.iter().map(|l| l.to_string()).collect()
    }

    #[test]
    fn every_form_of_the_line_is_init_s() {
        for line in [
            PLAIN,
            BEGAN,
            ENDED,
            &format!("{BEGAN}, 3 earlier spells not reported"),
            &format!("{ENDED}\r\n"),
            "init: pipe budget serve: at least 1 overruns, at least 1 in all",
        ] {
            assert!(budget_line(line), "{line}");
        }
        assert!(spell_line(BEGAN) && spell_line(ENDED));
        assert!(!spell_line(PLAIN));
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
            &format!("{BEGAN}, some earlier spells not reported"),
            &format!("{ENDED} and more"),
            "init: datafs budget serve: overrun ended after a while, at least 9000 in all",
            "rp1: link status 0x000000init: pipe budget serve: at least 9 overruns, at least \
             10 in all",
        ] {
            assert!(!budget_line(line), "{line}");
        }
    }

    #[test]
    fn init_s_lines_go_and_every_other_line_stays() {
        assert_eq!(
            without(&lines(&[PLAIN, "a", BEGAN, "b", "stray", PLAIN])),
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
    /// every form in it and still fails on a line of anyone else.
    #[test]
    fn the_ash_row_takes_init_s_lines_and_fails_on_a_foreign_one() {
        let mut said = vec!["shell-ready".to_owned()];
        said.extend(crate::ASH_NAMES_OUTPUT.map(str::to_owned));
        said.insert(3, BEGAN.to_owned());
        said.insert(1, PLAIN.to_owned());
        assert_eq!(crate::expect_ash_names(&said), Ok(()));
        said.insert(2, "stray: a line".to_owned());
        assert!(crate::expect_ash_names(&said).is_err());
    }
}
