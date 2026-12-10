// SPDX-License-Identifier: GPL-3.0-or-later WITH GCC-exception-3.1
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The rules of the descriptor of the windows (`Target::Windows`, `stafeto_windows_fd`) that need
//! no kernel: when it is ready, when a record by edge reports again, which thread holds the hint
//! of the composition service, and the flags it always carries. `posix-abi` (`window.rs`,
//! `wait.rs`, `epoll.rs`, `shared.rs`) takes the decisions from here, so that host tests drive
//! them.

use posix_fd::Flags;

/// The descriptor is ready for reading when a window has bits that no `stafeto_windows_wait` took
/// (`pending` holds the buffers' pending bits of each window by place), when a window was marked
/// gone, or when the manager's ring has events. It never reports anything else.
pub fn ready(pending: &[u32], gone: u32, manager_pending: bool) -> bool {
    pending.iter().any(|&bits| bits != 0) || gone != 0 || manager_pending
}

/// A record by edge reports when the descriptor is ready and the count of arrivals is not the one
/// the record saw at its last report (`seen`): the new value to keep, or None. The counts are 32
/// bits and wrap by modulus, so a record that reported at 0xFFFF_FFFF reports again at 0.
pub fn edge_report(ready: bool, arrivals: u32, seen: u32) -> Option<u32> {
    (ready && arrivals != seen).then_some(arrivals)
}

/// What a thread that is about to wait on the descriptor does about the hint of the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The thread holds the hint place already, or takes it now (`owner` empty): it looks, and
    /// sends the hint when the service holds none of its channel.
    Own,
    /// Another thread holds the place: this one looks with a pause of a millisecond.
    Beside,
}

/// `owner` is the thread (a non-zero token) that holds the place, 0 for none; `me` is the calling
/// thread's token.
pub fn claim(owner: usize, me: usize) -> Claim {
    if owner == 0 || owner == me {
        Claim::Own
    } else {
        Claim::Beside
    }
}

/// The descriptor's flags: close on exec and close on fork, always. A change that lacks either is
/// EINVAL (the descriptor has no meaning in a child or a new image).
pub fn flags_ok(flags: Flags) -> bool {
    flags.close_on_exec && flags.close_on_fork
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_ready_for_bits_a_gone_window_or_the_manager() {
        assert!(!ready(&[0; 8], 0, false));
        assert!(!ready(&[], 0, false));
        assert!(ready(&[0, 4, 0], 0, false));
        assert!(ready(&[0; 8], 1 << 3, false));
        assert!(ready(&[0; 8], 0, true));
    }

    #[test]
    fn a_record_by_edge_reports_each_arrival_once() {
        assert_eq!(edge_report(true, 1, 0), Some(1));
        assert_eq!(edge_report(true, 1, 1), None);
        assert_eq!(edge_report(true, 2, 1), Some(2));
        assert_eq!(edge_report(false, 5, 1), None);
        // The count wraps by modulus: 0 after 0xFFFF_FFFF is an arrival.
        assert_eq!(edge_report(true, 0, u32::MAX), Some(0));
        // 2^32 arrivals later the count is the one seen: the arrivals that came in between are
        // reported by the ones that follow.
        assert_eq!(edge_report(true, 7, 7), None);
    }

    #[test]
    fn the_hint_place_goes_to_the_first_thread_and_the_others_look_beside() {
        assert_eq!(claim(0, 5), Claim::Own);
        assert_eq!(claim(5, 5), Claim::Own);
        assert_eq!(claim(6, 5), Claim::Beside);
    }

    #[test]
    fn the_descriptor_always_closes_on_exec_and_on_fork() {
        let both = Flags {
            close_on_exec: true,
            close_on_fork: true,
        };
        assert!(flags_ok(both));
        assert!(!flags_ok(Flags {
            close_on_exec: false,
            close_on_fork: true
        }));
        assert!(!flags_ok(Flags {
            close_on_exec: true,
            close_on_fork: false
        }));
    }
}
