// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The lines the command prints, from the records of the service. Each function takes records and
//! gives text (no clock, no output), so the lines are fixed by the tests below.

use crate::select::{Kind, Layer};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use proto_layer as l;

/// `bytes` as text with the bytes of a control character, a byte that is no UTF-8 and a delete
/// shown as `?`: a note or a path the service holds cannot move the cursor of a terminal.
pub fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{fffd}' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// A digest as 64 hex digits.
pub fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The first 12 hex digits of a digest, or `-` for the zero digest of a layer that is not sealed.
fn short(digest: &[u8; 32]) -> String {
    if *digest == [0; 32] {
        "-".to_string()
    } else {
        hex(digest)[..crate::PREFIX_MIN].to_string()
    }
}

fn shown(digest: &[u8; 32], verbose: bool) -> String {
    if verbose && *digest != [0; 32] {
        hex(digest)
    } else {
        short(digest)
    }
}

/// `YYYY-MM-DD hh:mm:ss` in UTC for `seconds` since the Unix epoch, `-` for 0 (a layer that was
/// never frozen has no time).
pub fn time(seconds: u64) -> String {
    if seconds == 0 {
        return "-".to_string();
    }
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    // The civil date of a day number (days from 1970-01-01), by the era method.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The state of a layer in a line of `list`.
pub fn state(layer: &Layer) -> &'static str {
    match layer.kind {
        Kind::Live => "live",
        Kind::Frozen if layer.deferred => "deferred",
        Kind::Frozen if layer.removing => "removing",
        Kind::Frozen if layer.squash => "squash",
        _ => "frozen",
    }
}

/// The line of a layer in `layer list`: the number, the state, `sealed` or `unsealed`, the first
/// 12 digits of the root and of the chain id (`-` for a layer that is not sealed; all 64 with
/// `verbose`), the bytes, the time, `damaged` when the last check found a difference, and the note.
pub fn list_line(layer: &Layer, verbose: bool) -> String {
    let mut line = format!(
        "{:02} {} {} {} {} {} {}",
        layer.number,
        state(layer),
        if layer.sealed { "sealed" } else { "unsealed" },
        shown(&layer.root, verbose),
        shown(&layer.chain, verbose),
        layer.bytes,
        time(layer.time),
    );
    if layer.damaged {
        line.push_str(" damaged");
    }
    if !layer.note.is_empty() {
        line.push(' ');
        line.push_str(&layer.note);
    }
    line
}

/// The line of the lower set in `layer list`, with the root of its entry.
pub fn packages_line(layer: &Layer, verbose: bool) -> String {
    format!("[packages] {}", shown(&layer.root, verbose))
}

/// The line of a package under `[packages]`.
pub fn package_line(name: &[u8], version: &[u8]) -> String {
    format!("  {} {}", printable(name), printable(version))
}

/// The flags of STATUS in words.
pub fn flag_words(flags: u32) -> Vec<&'static str> {
    let mut words = Vec::new();
    for (bit, word) in [
        (l::STATUS_STARTING, "starting"),
        (l::STATUS_NO_STORE, "no store"),
        (l::STATUS_UNSEALED, "unsealed"),
        (l::STATUS_DEGRADED, "degraded (until the next start)"),
        (l::STATUS_PARTIAL, "partial"),
    ] {
        if flags & bit != 0 {
            words.push(word);
        }
    }
    words
}

/// The job STATUS names, in words.
pub fn job_word(job: u32) -> &'static str {
    match job {
        l::JOB_COPY_UP => "copy up",
        l::JOB_SEAL => "seal",
        l::JOB_CHECK => "check",
        l::JOB_SQUASH => "squash",
        l::JOB_EXPORT => "export",
        l::JOB_IMPORT => "import",
        l::JOB_REMOVE => "remove",
        _ => "none",
    }
}

/// The job and its progress as one phrase: `none`, or `seal, 3 of 7 done`.
pub fn job_phrase(stat: &l::Stat) -> String {
    if stat.job == l::JOB_NONE {
        "none".to_string()
    } else {
        format!(
            "{}, {} of {} done",
            job_word(stat.job),
            stat.done,
            stat.total
        )
    }
}

/// The words for what the first waiting order waits for (`l::WAITS_`).
fn waits_phrase(waits: u8) -> &'static str {
    match waits {
        l::WAITS_ORDER => "an order in progress",
        l::WAITS_SEAL => "a seal or a check",
        l::WAITS_JOBS => "jobs",
        l::WAITS_BUILD => "the index build",
        _ => "its turn",
    }
}

/// The lines of `layer status`; the line of the queue only when orders wait.
pub fn status_lines(stat: &l::Stat) -> Vec<String> {
    let flags = flag_words(stat.flags);
    let held = stat.frozen + stat.deferred + 1;
    let mut lines = vec![
        format!("live layer: {:02}", stat.live),
        // The service does not count changed names and bytes (it reports 0 for both): `-`.
        format!(
            "names: {} added, - changed, {} deleted",
            stat.added, stat.deleted
        ),
        "bytes: -".to_string(),
        format!(
            "layers: {held} of {} held ({} frozen, {} deferred, the live layer)",
            l::LAYERS_MAX,
            stat.frozen,
            stat.deferred
        ),
        format!("job: {}", job_phrase(stat)),
        format!("jobs waiting: {}", stat.queued),
    ];
    if stat.orders > 0 {
        lines.push(format!(
            "queue: {}, first waits on {}",
            stat.orders,
            waits_phrase(stat.waits)
        ));
    }
    lines.push(format!(
        "flags: {}",
        if flags.is_empty() {
            "none".to_string()
        } else {
            flags.join(", ")
        }
    ));
    lines
}

/// What a request that was answered BUSY found in the way, from STATUS: the job that runs, or the
/// writers of the live layer.
pub fn busy_what(stat: &l::Stat) -> String {
    if stat.job == l::JOB_NONE {
        "no job runs: a file of the live layer is open for writing, or another change is under way"
            .to_string()
    } else {
        format!("a job runs: {}, {} waiting", job_phrase(stat), stat.queued)
    }
}

/// The line of a snapshot that was sealed.
pub fn froze_line(frozen: &l::Frozen) -> String {
    format!(
        "froze layer {:02}, root {}, chain {}, live layer {:02}",
        frozen.sealed.number,
        hex(&frozen.sealed.root),
        hex(&frozen.sealed.chain),
        frozen.live
    )
}

/// The line of a snapshot at the commit: the layer is frozen and its seal is still to come.
pub fn commit_line(frozen: &l::Frozen) -> String {
    format!(
        "froze layer {:02}, live layer {:02}",
        frozen.sealed.number, frozen.live
    )
}

/// The line when the seal of a layer is there.
pub fn sealed_line(sealed: &l::Sealed) -> String {
    format!(
        "layer {:02} sealed, root {}, chain {}",
        sealed.number,
        hex(&sealed.root),
        hex(&sealed.chain)
    )
}

/// What the command says when it leaves the seal to go on in the service.
pub const BACKGROUND: &str = "sealing goes on in the background; layer status shows it";

/// The lines of a snapshot as FREEZE answers it: sealed, or (after a CANCEL that came after the
/// commit) not sealed yet, the seal going on in the service.
pub fn freeze_lines(frozen: &l::Frozen) -> Vec<String> {
    if frozen.sealed.is_sealed() {
        vec![froze_line(frozen)]
    } else {
        vec![
            format!(
                "froze layer {:02}, not sealed yet, live layer {:02}",
                frozen.sealed.number, frozen.live
            ),
            "sealing goes on in the background".to_string(),
        ]
    }
}

/// The lines of a rollback: the layer the root went back to, the new live layer and the warning.
pub fn rollback_lines(target: u32, live: u32) -> Vec<String> {
    vec![
        format!("rolled back to layer {target:02}, live layer {live:02}"),
        "programs that hold directories of the root get EIO; a reboot is the clean way".to_string(),
    ]
}

/// The line of a squash.
pub fn squash_line(from: u32, to: u32, sealed: &l::Sealed) -> String {
    format!(
        "squashed layers {from:02} to {to:02} into layer {:02}, root {}, chain {}",
        sealed.number,
        hex(&sealed.root),
        hex(&sealed.chain)
    )
}

/// The lines of a removal: the layers that go and the note that the files go in the background.
pub fn removed_lines(count: u32) -> Vec<String> {
    vec![
        format!(
            "removed {count} {}",
            if count == 1 { "layer" } else { "layers" }
        ),
        "the files go in the background".to_string(),
    ]
}

/// The line of a layer a check found clean.
pub fn check_ok_line(layer: u32, files: u64) -> String {
    format!(
        "layer {layer:02}: {files} {} match",
        if files == 1 { "file" } else { "files" }
    )
}

/// The line of the first difference a check found.
pub fn check_bad_line(layer: u32, path: &[u8]) -> String {
    format!("layer {layer:02}: {} differs", printable(path))
}

/// The line of a layer `check all` passed over because its seal is not done.
pub fn check_skipped_line(layer: u32) -> String {
    format!("layer {layer:02}: not sealed yet, not checked")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(number: u32, kind: Kind) -> Layer {
        Layer {
            number,
            kind,
            sealed: false,
            deferred: false,
            removing: false,
            squash: false,
            damaged: false,
            root: [0; 32],
            chain: [0; 32],
            bytes: 0,
            time: 0,
            note: String::new(),
        }
    }

    #[test]
    fn the_time_is_the_utc_date() {
        assert_eq!(time(0), "-");
        assert_eq!(time(1), "1970-01-01 00:00:01");
        assert_eq!(time(86_399), "1970-01-01 23:59:59");
        assert_eq!(time(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(time(1_000_000_000), "2001-09-09 01:46:40");
        assert_eq!(time(1_780_000_000), "2026-05-28 20:26:40");
        assert_eq!(time(1_793_705_600), "2026-11-03 11:33:20");
        assert_eq!(time(4_102_444_799), "2099-12-31 23:59:59");
        // The day after a leap day and the end of a year.
        assert_eq!(time(1_709_251_200), "2024-03-01 00:00:00");
        assert_eq!(time(1_798_761_599), "2026-12-31 23:59:59");
    }

    #[test]
    fn a_sealed_layer_line_has_the_root_and_the_chain_id() {
        let mut x = layer(1, Kind::Frozen);
        x.sealed = true;
        x.root = [0xab; 32];
        x.chain = [0xcd; 32];
        x.bytes = 12_288;
        x.time = 1_000_000_000;
        x.note = "first".into();
        assert_eq!(
            list_line(&x, false),
            "01 frozen sealed abababababab cdcdcdcdcdcd 12288 2001-09-09 01:46:40 first"
        );
        assert_eq!(
            list_line(&x, true),
            format!(
                "01 frozen sealed {} {} 12288 2001-09-09 01:46:40 first",
                "ab".repeat(32),
                "cd".repeat(32)
            )
        );
        x.damaged = true;
        x.note.clear();
        assert_eq!(
            list_line(&x, false),
            "01 frozen sealed abababababab cdcdcdcdcdcd 12288 2001-09-09 01:46:40 damaged"
        );
        x.deferred = true;
        assert!(list_line(&x, false).starts_with("01 deferred sealed "));
        x.deferred = false;
        x.removing = true;
        assert!(list_line(&x, false).starts_with("01 removing sealed "));
        x.removing = false;
        x.squash = true;
        assert!(list_line(&x, false).starts_with("01 squash sealed "));
    }

    #[test]
    fn an_unsealed_and_the_live_layer_show_dashes() {
        assert_eq!(
            list_line(&layer(2, Kind::Frozen), false),
            "02 frozen unsealed - - 0 -"
        );
        assert_eq!(
            list_line(&layer(3, Kind::Live), true),
            "03 live unsealed - - 0 -"
        );
        let mut p = layer(0, Kind::Packages);
        p.root = [0x0f; 32];
        assert_eq!(packages_line(&p, false), "[packages] 0f0f0f0f0f0f");
        assert_eq!(
            packages_line(&p, true),
            format!("[packages] {}", "0f".repeat(32))
        );
        p.root = [0; 32];
        assert_eq!(packages_line(&p, false), "[packages] -");
        assert_eq!(package_line(b"busybox", b"1.37.0-1"), "  busybox 1.37.0-1");
    }

    #[test]
    fn status_says_every_count_and_every_flag_in_words() {
        let mut s = l::Stat {
            live: 3,
            frozen: 2,
            deferred: 1,
            flags: 0,
            generation: 1,
            added: 12,
            changed: 0,
            deleted: 2,
            names: 14,
            bytes: 0,
            job: l::JOB_NONE,
            queued: 0,
            done: 0,
            total: 0,
            orders: 0,
            waits: 0,
        };
        assert_eq!(
            status_lines(&s),
            [
                "live layer: 03",
                "names: 12 added, - changed, 2 deleted",
                "bytes: -",
                "layers: 4 of 16 held (2 frozen, 1 deferred, the live layer)",
                "job: none",
                "jobs waiting: 0",
                "flags: none",
            ]
        );
        s.flags = l::STATUS_STARTING
            | l::STATUS_NO_STORE
            | l::STATUS_UNSEALED
            | l::STATUS_DEGRADED
            | l::STATUS_PARTIAL;
        s.job = l::JOB_SEAL;
        s.queued = 2;
        s.done = 3;
        s.total = 7;
        s.orders = 2;
        s.waits = l::WAITS_SEAL;
        let lines = status_lines(&s);
        assert_eq!(lines[6], "queue: 2, first waits on a seal or a check");
        assert_eq!(lines.len(), 8);
        s.orders = 0;
        s.waits = 0;
        let lines = status_lines(&s);
        assert_eq!(lines[4], "job: seal, 3 of 7 done");
        assert_eq!(lines[5], "jobs waiting: 2");
        assert_eq!(
            lines[6],
            "flags: starting, no store, unsealed, degraded (until the next start), partial"
        );
        for (job, word) in [
            (l::JOB_COPY_UP, "copy up"),
            (l::JOB_CHECK, "check"),
            (l::JOB_SQUASH, "squash"),
            (l::JOB_EXPORT, "export"),
            (l::JOB_IMPORT, "import"),
            (l::JOB_REMOVE, "remove"),
        ] {
            assert_eq!(job_word(job), word);
        }
    }

    #[test]
    fn the_answers_of_the_operations_have_fixed_lines() {
        let sealed = l::Sealed {
            number: 1,
            root: [1; 32],
            chain: [2; 32],
        };
        let frozen = l::Frozen { sealed, live: 2 };
        assert_eq!(
            freeze_lines(&frozen),
            [format!(
                "froze layer 01, root {}, chain {}, live layer 02",
                "01".repeat(32),
                "02".repeat(32)
            )]
        );
        let open = l::Frozen {
            sealed: l::Sealed {
                number: 1,
                root: [0; 32],
                chain: [0; 32],
            },
            live: 2,
        };
        assert_eq!(
            freeze_lines(&open),
            [
                "froze layer 01, not sealed yet, live layer 02",
                "sealing goes on in the background"
            ]
        );
        assert_eq!(commit_line(&open), "froze layer 01, live layer 02");
        assert_eq!(
            sealed_line(&sealed),
            format!(
                "layer 01 sealed, root {}, chain {}",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
        assert_eq!(
            BACKGROUND,
            "sealing goes on in the background; layer status shows it"
        );
        assert_eq!(
            rollback_lines(0, 4),
            [
                "rolled back to layer 00, live layer 04",
                "programs that hold directories of the root get EIO; a reboot is the clean way"
            ]
        );
        assert_eq!(
            squash_line(0, 1, &sealed),
            format!(
                "squashed layers 00 to 01 into layer 01, root {}, chain {}",
                "01".repeat(32),
                "02".repeat(32)
            )
        );
        assert_eq!(
            removed_lines(2),
            ["removed 2 layers", "the files go in the background"]
        );
        assert_eq!(removed_lines(1)[0], "removed 1 layer");
        assert_eq!(check_ok_line(3, 1_025), "layer 03: 1025 files match");
        assert_eq!(check_ok_line(3, 1), "layer 03: 1 file match");
        assert_eq!(check_bad_line(1, b"/tp/b"), "layer 01: /tp/b differs");
        assert_eq!(check_bad_line(1, b"/a\nb\xff"), "layer 01: /a?b? differs");
        assert_eq!(
            check_skipped_line(5),
            "layer 05: not sealed yet, not checked"
        );
    }

    #[test]
    fn what_stands_in_the_way_of_a_busy_request() {
        let mut s = l::Stat {
            live: 1,
            frozen: 0,
            deferred: 0,
            flags: 0,
            generation: 1,
            added: 0,
            changed: 0,
            deleted: 0,
            names: 0,
            bytes: 0,
            job: l::JOB_NONE,
            queued: 0,
            done: 0,
            total: 0,
            orders: 0,
            waits: 0,
        };
        assert!(busy_what(&s).starts_with("no job runs: a file of the live layer"));
        s.job = l::JOB_CHECK;
        s.queued = 1;
        s.done = 2;
        s.total = 9;
        assert_eq!(busy_what(&s), "a job runs: check, 2 of 9 done, 1 waiting");
    }
}
