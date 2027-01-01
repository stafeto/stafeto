// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The line of every refusal: one line on the standard error that names the code of the layer
//! service (`NOT_ALLOWED`, `BUSY`, `NOT_FOUND`, and the rest) and says what to do.

use crate::select::Miss;
use alloc::format;
use alloc::string::String;
use proto_layer as l;

/// The line of a user other than 0 who asked for a command that changes the layers.
pub const NOT_SUPERUSER: &str = "layer: only the superuser changes the layers";

/// The line of an image whose table has no layer service.
pub const NO_SERVICE: &str = "layer: this image has no layer service";

/// The line of a boot whose data volume came too late for the layer service, and the file by which
/// that service says so (`layerd::gaveup::LATE_MARK`).
pub const LATE_VOLUME: &str = "layer: the data volume was not ready in time, the root has no layers until the system starts again";
pub const LATE_VOLUME_MARK: &core::ffi::CStr = c"/run/layerd-late-volume";

/// The line of a layer service that never registered its root.
pub const NO_ROOT: &str = "layer: the layer service has not registered, try again";

/// The name of a code of the service.
pub fn code_name(code: u32) -> &'static str {
    match code {
        l::NOT_ALLOWED => "NOT_ALLOWED",
        l::BUSY => "BUSY",
        l::NOT_FOUND => "NOT_FOUND",
        l::UNSEALED => "UNSEALED",
        l::NOT_FROZEN => "NOT_FROZEN",
        l::BAD_RANGE => "BAD_RANGE",
        l::TOO_MANY => "TOO_MANY",
        l::NO_SPACE => "NO_SPACE",
        l::NO_STORE => "NO_STORE",
        l::MISMATCH => "MISMATCH",
        l::BAD_ARCHIVE => "BAD_ARCHIVE",
        l::TOO_LONG => "TOO_LONG",
        l::IO => "IO",
        l::INVALID => "INVALID",
        l::NO_JOB => "NO_JOB",
        l::IN_USE => "IN_USE",
        l::DAMAGED => "DAMAGED",
        l::STARTING => "STARTING",
        l::NO_BUFFER => "NO_BUFFER",
        l::WRITERS => "WRITERS",
        l::BUILDING => "STARTING",
        l::WALKING => "WALKING",
        _ => "UNKNOWN",
    }
}

/// What the operator should know about a code.
fn explanation(code: u32) -> &'static str {
    match code {
        l::NOT_ALLOWED => "only the superuser changes the layers",
        l::BUSY => "the layer service cannot hold the request now, try again",
        l::WRITERS => {
            "a file of the live layer is open for writing; close it or stop the program that holds it, then try again"
        }
        l::NOT_FOUND => "no layer has that number or chain id",
        l::UNSEALED => {
            "the layer is not sealed yet, try again when `layer status` shows no seal running"
        }
        l::NOT_FROZEN => "the live layer will not do here, only a frozen layer",
        l::BAD_RANGE => {
            "the layers are not frozen layers that follow one another, or a layer of the main stack was named for a removal"
        }
        l::TOO_MANY => "16 layers are held, squash or remove one first",
        l::NO_SPACE => "the volume or a table of the layer service is full",
        l::NO_STORE => "the root has no data volume",
        l::IO => {
            "the layer service failed the request; the request may or may not have been done, check the state with `layer status`"
        }
        l::DAMAGED => "the layers of the volume are damaged beyond what the start could raise",
        l::STARTING => "the layer service is still building its index, try again",
        l::WALKING => {
            "the data volume is being checked after a stop that was not clean and changes wait for it; nothing was done, try again in a while (a volume of 1 GiB takes about 70 s)"
        }
        l::IN_USE => "a process tree uses the layer",
        l::TOO_LONG => "a path is longer than the layers hold",
        _ => "the layer service refused the request",
    }
}

/// The line of a request the service refused with `code`.
pub fn refusal(verb: &str, code: u32) -> String {
    match code_name(code) {
        "UNKNOWN" => format!("layer: {verb}: CODE {code}: {}", explanation(code)),
        name => format!("layer: {verb}: {name}: {}", explanation(code)),
    }
}

/// The line of a request still answered BUSY after the last try, with what STATUS says runs.
pub fn busy(verb: &str, what: &str) -> String {
    format!("layer: {verb}: BUSY: {what}")
}

/// The line of a request whose session ended while the service served it (the service went and
/// came back): the service answers the next call, and what the old instance did is told by
/// `layer status` and `layer list`. The request is not sent again.
pub fn gone(verb: &str) -> String {
    format!(
        "layer: {verb}: IO: the layer service restarted while it served the request (EIO); the request may or may not have been done, check the state with `layer status`"
    )
}

/// The line of a request that a signal cut off before the service answered.
pub fn interrupted(verb: &str) -> String {
    format!(
        "layer: {verb}: interrupted before the layer service answered; the request may or may not have been done, check the state with `layer status`"
    )
}

/// The line of a word that names no layer or more than one.
pub fn miss(verb: &str, word: &str, miss: Miss) -> String {
    match miss {
        Miss::None => format!(
            "layer: {verb}: NOT_FOUND: no frozen layer has a chain id that begins with {word}"
        ),
        Miss::Several => format!(
            "layer: {verb}: NOT_FOUND: {word} begins the chain ids of more than one layer, give more digits"
        ),
    }
}

/// The line of a command a signal stopped before its request went: nothing was sent.
pub fn not_sent(verb: &str) -> String {
    format!("layer: {verb}: interrupted, nothing was sent")
}

/// The line of a check that passed over a layer whose seal is not done.
pub fn unchecked(layer: u32) -> String {
    format!("layer: check: UNSEALED: layer {layer:02} not checked, try again when the seal is done")
}

/// The line after a CANCEL the service answered BUSY: the job is past the point where it can stop.
pub fn past_commit(verb: &str) -> String {
    format!("layer: {verb}: past its commit, it runs to its end")
}

/// The line of a long wait with a terminal on the standard error.
pub const WAITING: &str = "waiting for the seal; Ctrl+C leaves it sealing in the background";

/// The line of a request that was cancelled before the service did anything.
pub fn cancelled(verb: &str) -> String {
    format!("layer: {verb}: cancelled, nothing was changed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_names_the_code() {
        for code in l::CODES {
            let line = refusal("freeze", code);
            assert!(line.starts_with("layer: freeze: "), "{line}");
            assert!(line.contains(code_name(code)), "{line}");
            assert_ne!(code_name(code), "UNKNOWN", "{code}");
        }
        assert_eq!(code_name(1), "UNKNOWN");
        assert_eq!(
            refusal("list", 258),
            "layer: list: CODE 258: the layer service refused the request"
        );
    }

    #[test]
    fn the_lines_of_the_refusals_the_command_names() {
        assert_eq!(
            refusal("rollback", l::NOT_FOUND),
            "layer: rollback: NOT_FOUND: no layer has that number or chain id"
        );
        assert!(refusal("freeze", l::TOO_MANY).contains("TOO_MANY: 16 layers are held"));
        assert!(refusal("check", l::UNSEALED).contains("UNSEALED: "));
        assert!(refusal("remove", l::BAD_RANGE).contains("BAD_RANGE: "));
        assert!(refusal("freeze", l::NO_SPACE).contains("NO_SPACE: "));
        assert!(refusal("freeze", l::NO_STORE).contains("NO_STORE: "));
        assert!(refusal("check", l::DAMAGED).contains("DAMAGED: "));
        assert!(refusal("status", l::STARTING).contains("STARTING: "));
        assert!(
            refusal("freeze", l::WALKING).contains("WALKING: the data volume is being checked")
        );
        assert!(refusal("freeze", l::NOT_FROZEN).contains("NOT_FROZEN: "));
        assert!(refusal("freeze", l::NOT_ALLOWED).contains("NOT_ALLOWED: "));
        // The refusal that waits for the operator names its cause.
        assert_eq!(
            refusal("freeze", l::WRITERS),
            "layer: freeze: WRITERS: a file of the live layer is open for writing; close it or stop the program that holds it, then try again"
        );
        assert_eq!(
            busy("freeze", "a job runs: seal, 1 of 2 done, 0 waiting"),
            "layer: freeze: BUSY: a job runs: seal, 1 of 2 done, 0 waiting"
        );
    }

    #[test]
    fn an_end_of_the_service_is_reported_as_eio_with_the_advice() {
        for line in [gone("squash"), refusal("squash", l::IO)] {
            assert!(line.contains("IO"), "{line}");
            assert!(line.contains("`layer status`"), "{line}");
        }
        assert!(gone("squash").contains("(EIO)"));
        assert!(gone("squash").contains("may or may not have been done"));
        assert!(interrupted("freeze").contains("`layer status`"));
    }

    #[test]
    fn the_lines_of_a_signal_and_of_a_layer_passed_over() {
        assert_eq!(
            not_sent("check"),
            "layer: check: interrupted, nothing was sent"
        );
        assert_eq!(
            unchecked(3),
            "layer: check: UNSEALED: layer 03 not checked, try again when the seal is done"
        );
        assert_eq!(
            past_commit("rollback"),
            "layer: rollback: past its commit, it runs to its end"
        );
    }

    #[test]
    fn a_word_that_names_nothing_or_several_layers() {
        assert_eq!(
            miss("check", "0123456789ab", Miss::None),
            "layer: check: NOT_FOUND: no frozen layer has a chain id that begins with 0123456789ab"
        );
        assert!(miss("check", "0123456789ab", Miss::Several).contains("more than one layer"));
        assert_eq!(
            cancelled("check"),
            "layer: check: cancelled, nothing was changed"
        );
    }
}
