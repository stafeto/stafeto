// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The errno of a long operation whose "cancel k" is refused (long.rs).

/// `ended` is why the wait ended (the refusal a "take k" answered, a deadline, a check of the
/// caller) and None when a signal or a cancellation ended it; `refused` is the errno of the refusal
/// of "cancel k". A service that answers "take k" with a refusal has already ended the operation
/// and refuses its cancel with BAD_STATE, so the reason the wait ended is the answer of the call.
pub fn refused_cancel(ended: Option<i32>, refused: i32) -> i32 {
    ended.unwrap_or(refused)
}
