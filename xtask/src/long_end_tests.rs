// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Host checks of the end of a long operation (`lib/posix-abi/src/long_end.rs`).

use crate::long_end::refused_cancel;

#[test]
fn the_refusal_that_ended_a_wait_is_kept_over_the_refused_cancel() {
    const EAGAIN: i32 = 11;
    const EBUSY: i32 = 16;
    const EPIPE: i32 = 32;
    assert_eq!(refused_cancel(Some(EPIPE), EBUSY), EPIPE);
    assert_eq!(refused_cancel(Some(EAGAIN), EBUSY), EAGAIN);
    assert_eq!(refused_cancel(None, EBUSY), EBUSY);
}
