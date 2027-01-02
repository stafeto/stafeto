// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! No handler of the program runs while the library makes its routing thread
//! (#1845): a hook of the layer raises a signal at that place, and its handler
//! runs once the thread is made. A handler inside would find the next
//! `pthread_create` of its thread taken for the routing thread, and a `fork`
//! or a `siglongjmp` would leave the mark for good.
use super::*;
use crate::layer::signals::{self as api, SigAction};

/// A real-time signal no other stage uses.
const SIGNAL: c_int = 60;
/// 0 until the handler ran, then 1 plus whether the routing thread was being made.
static RAN: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn handler(_: c_int) {
    RAN.store(
        1 + usize::from(posix_abi::relibc::probe_router_making()),
        Ordering::SeqCst,
    );
}

fn raise() {
    let action = SigAction {
        handler: handler as *const () as u64,
        mask: 0,
        flags: 0,
    };
    if unsafe { api::sigaction(SIGNAL, &action, ptr::null_mut()) } == 0 {
        ffi::pthread_kill(ffi::pthread_self(), SIGNAL);
    }
}

/// Before the first thread of real time.
pub(super) fn arm() {
    posix_abi::relibc::probe_router_hook(raise);
}

/// After the first thread of real time.
pub(super) fn held() -> bool {
    let ran = RAN.load(Ordering::SeqCst);
    if ran != 1 {
        rt::println!(
            "posix-thread-probe: a handler ran inside the making of the routing thread, or none ran ({ran})"
        );
    }
    ran == 1
}
