// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `cargo xtask posix-ipc-break-aio FEATURE`: the deliberate breaks of
//! relibc for aio: the number of a descriptor that changes hands
//! (tests/posix-ipc/aio_close.c), and the queues and their notices
//! (aio_queue.c), each caught by its row. They need
//! `STAFETO_RELIBC_LOCAL`.

/// The rows of the two files, in the order they run.
const ROWS: &[&str] = &[
    "aio_close_pipe",
    "aio_close_dup",
    "aio_close_file",
    "aio_close_handler",
    "aio_close_stale",
    "aio_close_file_handler",
    "aio_close_fork",
    "aio_close_no_number",
    "aio_close_high",
    "aio_close_in_notice",
    "aio_two_ways",
    "aio_notice_again",
    "aio_notice_code",
    "aio_notice_attributes",
    "aio_refused_wakes",
    "aio_notice_holds_nothing",
];

/// Each break and the row of the probe that fails with it.
const BREAKS: &[(&str, &str)] = &[
    ("break-aio-close-keeps-queue", "aio_close_pipe"),
    ("break-aio-dup-keeps-queue", "aio_close_dup"),
    ("break-aio-close-no-wait", "aio_close_file"),
    ("break-aio-close-handler-locks", "aio_close_handler"),
    ("break-aio-copy-on-fork", "aio_close_fork"),
    ("break-aio-close-bare-number", "aio_close_no_number"),
    ("break-aio-copy-low", "aio_close_high"),
    ("break-aio-closed-kept", "aio_close_stale"),
    ("break-aio-one-queue", "aio_two_ways"),
    ("break-aio-notice-once", "aio_notice_again"),
    ("break-aio-notice-code", "aio_notice_code"),
    ("break-aio-attr-by-pointer", "aio_notice_attributes"),
    ("break-aio-refused-silent", "aio_refused_wakes"),
    ("break-aio-notice-naps", "aio_notice_holds_nothing"),
];

/// `cargo xtask posix-ipc-break-aio FEATURE`: one break in a run of xtask,
/// since a run builds the probe once.
pub(crate) fn probe_break(named: &[String]) -> Result<(), String> {
    let [feature] = named else {
        return Err(usage());
    };
    let Some(&(_, row)) = BREAKS.iter().find(|(name, _)| name == feature) else {
        return Err(usage());
    };
    if std::env::var_os("STAFETO_RELIBC_LOCAL").is_none() {
        return Err("posix-ipc-break-aio needs STAFETO_RELIBC_LOCAL".to_owned());
    }
    // SAFETY: xtask is single-threaded here; the child builds read the variable.
    unsafe { std::env::set_var("STAFETO_RELIBC_PROBE_BREAK", feature) };
    let result = super::posix_ipc_run(false);
    // SAFETY: as above.
    unsafe { std::env::remove_var("STAFETO_RELIBC_PROBE_BREAK") };
    let lines = result?;
    let passed = |name: &str| {
        let said = format!("posix-ipc: {name} ok");
        lines.iter().any(|line| line.contains(&said))
    };
    // The rows before this one pass, and this one fails at a check of its own.
    let mut before = ROWS.iter().copied().take_while(|&name| name != row);
    let failed = lines.iter().find(|line| line.contains("posix-ipc: line "));
    match failed {
        Some(line) if !passed(row) && before.all(passed) => {
            println!("posix-ipc-break-aio: {feature} is caught by {row}: {line}");
            Ok(())
        }
        _ => Err(format!(
            "posix-ipc-break-aio: {feature} was not caught by {row}"
        )),
    }
}

fn usage() -> String {
    let names: Vec<&str> = BREAKS.iter().map(|&(name, _)| name).collect();
    format!(
        "usage: cargo xtask posix-ipc-break-aio {{{}}}",
        names.join("|")
    )
}
