// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! What the switch decides, apart from the device and the threads (note
//! Sh4): the consumers' rings (`ring`), the tables (`tables`), where a
//! frame goes and what a consumer may send (`route`), and the commands
//! between the stack thread and the switch thread (`commands`), and which
//! frames carry a sum a stack need not check (`sums`), and the frames of the segmentation
//! offload the switch holds across steps (`tso`). Nothing
//! here allocates or touches a device; the host tests run all of it.

pub mod commands;
pub mod ring;
pub mod route;
pub mod sums;
pub mod tables;
pub mod tso;
pub mod zc;

/// The level of the switch thread, its channel and its timer: the one `lib/levels` gives it, above
/// every service that has no deadline of its own. The build `break-switch-below-stack` puts it one
/// below the stack's, whose level is `level` (the deliberate fault the probe `switch-response`
/// must see).
pub fn switch_level(level: u8) -> u8 {
    if cfg!(feature = "break-switch-below-stack") {
        level - 1
    } else {
        levels::NETD_SWITCH.level
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_switch_thread_is_above_the_stack() {
        let stack = levels::NETD_STACK0.level;
        assert!(switch_level(stack) > stack, "the switch is above the stack");
    }
}
