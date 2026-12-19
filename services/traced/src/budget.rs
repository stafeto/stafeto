// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the program does with its budget. The contract of its level (docs/levels.md) holds only
//! while the thread runs under the budget, so a program that cannot bind it runs nothing.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    Go,
    Idle,
}

/// `bound`: whether the thread runs under its budget now. The program asks this before it reads
/// the file, opens the rings or sends anything.
pub fn decide(bound: bool) -> Run {
    #[cfg(feature = "break-run-unbudgeted")]
    {
        let _ = bound;
        return Run::Go;
    }
    #[cfg(not(feature = "break-run-unbudgeted"))]
    if bound { Run::Go } else { Run::Idle }
}
