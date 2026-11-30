// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The probe of whole lines on the console (`cargo xtask console-lines`,
//! tests/console-lines, stafeto#667): the console's driver and six copies of
//! one program print lines of four lengths at once, one kind of which stops
//! after its first piece for longer than the driver's first bound of two
//! empty batches of the log. The verdict: every line of every writer comes
//! to the console once, whole, with nothing of another writer inside it and
//! no mark of a line cut (console_line::CUT).

use std::collections::HashSet;
use std::time::Duration;

use crate::{
    BOOT_PROFILE, INIT_STACK_SIZE, ImageProgram, SVC_STACK_SIZE, UART_STACK_SIZE, build_boot_image,
    probe_command, qemu,
};

const PROGRAMS: [ImageProgram; 3] = [
    ("init", "init", INIT_STACK_SIZE, &["table-console-lines"]),
    ("uart", "uart", UART_STACK_SIZE, &[]),
    ("console-lines", "console-lines", SVC_STACK_SIZE, &[]),
];

/// The writers and the rounds each prints (tests/console-lines).
const WRITERS: usize = 6;
const ROUNDS: usize = 24;
/// The kinds of line and the length of the filler of each.
const KINDS: [(char, usize); 4] = [('s', 12), ('m', 70), ('l', 170), ('p', 120)];
/// The start of console_line::CUT.
const CUT_MARK: &str = "[console: earlier part";
const TIMEOUT: Duration = Duration::from_secs(300);

/// The line the writer `w` prints in round `n` of kind `kind`.
fn expected(w: usize, n: usize, kind: char, fill: usize) -> String {
    let letter = char::from(b'a' + ((w * 7 + n) % 26) as u8);
    let filler: String = std::iter::repeat_n(letter, fill).collect();
    format!("console-lines w{w} n{n:03} k{kind} {filler} end")
}

/// Judges the lines of a run: each line of the probe once and whole.
pub fn verdict(lines: &[String]) -> Result<usize, String> {
    let want: HashSet<String> = (0..WRITERS)
        .flat_map(|w| {
            (0..ROUNDS).flat_map(move |n| KINDS.map(|(kind, fill)| expected(w, n, kind, fill)))
        })
        .collect();
    let mut seen = HashSet::new();
    for l in lines {
        let l = l.trim_end_matches('\r');
        if l.contains(CUT_MARK) {
            return Err(format!("a mark of a line cut: {l:?}"));
        }
        if l.contains("console-lines w") && !l.starts_with("console-lines w") {
            return Err(format!("another writer's text before a line: {l:?}"));
        }
        if l.starts_with("console-lines w") || (l.ends_with(" end") && !l.starts_with("init:")) {
            if !want.contains(l) {
                return Err(format!("a line cut or glued: {l:?}"));
            }
            if !seen.insert(l.to_owned()) {
                return Err(format!("a line twice: {l:?}"));
            }
        }
    }
    if seen.len() != want.len() {
        let missing = want.iter().find(|l| !seen.contains(*l));
        return Err(format!(
            "{} of {} lines came; one missing: {missing:?}",
            seen.len(),
            want.len()
        ));
    }
    Ok(seen.len())
}

/// `cargo xtask console-lines`.
pub fn probe() -> Result<(), String> {
    let image = build_boot_image("boot-console-lines.img", &PROGRAMS, BOOT_PROFILE)?;
    let (cmd, _) = probe_command(&image, false)?;
    let mut run = qemu::Run::start(cmd, qemu::Input::Pipe)?;
    let result = (|| {
        for w in 0..WRITERS {
            run.expect_seen(&format!("console-lines: w{w} done"), TIMEOUT)?;
        }
        Ok::<(), String>(())
    })();
    let output = run.stop();
    result?;
    let n = verdict(&output.lines)?;
    println!(
        "console-lines: {n} lines of {WRITERS} writers, four lengths up to 200 bytes, one kind stopped after its first piece: each came once and whole"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<String> {
        (0..WRITERS)
            .flat_map(|w| {
                (0..ROUNDS).flat_map(move |n| KINDS.map(|(kind, fill)| expected(w, n, kind, fill)))
            })
            .collect()
    }

    #[test]
    fn whole_lines_pass() {
        let mut lines = all();
        lines.insert(3, "init: console-lines-2 ended: exit code 0".to_owned());
        assert_eq!(verdict(&lines), Ok(WRITERS * ROUNDS * 4));
    }

    #[test]
    fn a_cut_line_fails() {
        let mut lines = all();
        let l = lines.remove(10);
        lines.insert(10, l[..59].to_owned());
        lines.insert(11, "datafs: serve ran 2160 us".to_owned());
        lines.insert(12, l[59..].to_owned());
        assert!(verdict(&lines).is_err());
    }

    #[test]
    fn a_glued_line_fails() {
        let mut lines = all();
        let l = lines.remove(10);
        lines.insert(10, format!("service frame: 17 {l}"));
        assert!(verdict(&lines).is_err());
    }

    #[test]
    fn a_missing_or_doubled_line_fails() {
        let mut lines = all();
        let l = lines.remove(10);
        assert!(verdict(&lines).is_err());
        lines.push(l.clone());
        lines.push(l);
        assert!(verdict(&lines).is_err());
    }
}
