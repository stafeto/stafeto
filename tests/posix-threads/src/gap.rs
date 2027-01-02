// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A handler that runs inside a call that is to wait, before the call
//! blocks, ends the call with EINTR: sigsuspend, a sleep, and the reads of a
//! timerfd and a signalfd. A hook of the layer raises the signal at that
//! place. A second thread sends a rescue after a second, so that a wait
//! that forgot the handler ends and the case says so. A sigwait takes the
//! signal such a handler sends to its thread or to the process.
use super::*;
use crate::layer::signals::{self as api, SigAction};
use posix_abi::timers::Spec;

/// The rescue's signal; 0 while no rescue is wanted.
static RESCUE: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicUsize = AtomicUsize::new(0);
static RESCUED: AtomicUsize = AtomicUsize::new(0);
static MAIN: AtomicU64 = AtomicU64::new(0);
/// What the handler sends: nothing (0), SIGUSR2 to its thread (1) or to the
/// process (2).
static SENDS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn handler(_: c_int) {
    match SENDS.swap(0, Ordering::SeqCst) {
        1 => {
            ffi::pthread_kill(ffi::pthread_self(), SIGUSR2);
        }
        2 => {
            let _ = abi::process::kill(abi::process::getpid(), SIGUSR2);
        }
        _ => {}
    }
}

fn raise() {
    ffi::pthread_kill(ffi::pthread_self(), SIGUSR1);
}

fn nap() {
    let _ = abi::threads::sleep::nanosleep(abi::metadata::Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    });
}

unsafe extern "C" fn rescue(_: *mut c_void) -> *mut c_void {
    for _ in 0..100 {
        if DONE.load(Ordering::SeqCst) != 0 {
            return ptr::null_mut();
        }
        nap();
    }
    RESCUED.store(1, Ordering::SeqCst);
    let signal = RESCUE.load(Ordering::SeqCst) as c_int;
    ffi::pthread_kill(MAIN.load(Ordering::SeqCst), signal);
    ptr::null_mut()
}

/// Runs `wait` with the signal raised at its gap: the wait ends by itself,
/// with `ends`.
fn case(name: &str, signal: c_int, ends: c_int, wait: impl FnOnce() -> c_int) -> bool {
    DONE.store(0, Ordering::SeqCst);
    RESCUED.store(0, Ordering::SeqCst);
    RESCUE.store(signal as usize, Ordering::SeqCst);
    let mut thread = 0;
    if unsafe { ffi::pthread_create(&mut thread, ptr::null(), Some(rescue), ptr::null_mut()) } != 0
    {
        return false;
    }
    abi::signals::probe_gap_hook(raise);
    let error = wait();
    DONE.store(1, Ordering::SeqCst);
    let joined = unsafe { ffi::pthread_join(thread, ptr::null_mut()) } == 0;
    let ok = joined && error == ends && RESCUED.load(Ordering::SeqCst) == 0;
    if !ok {
        rt::println!("posix-thread-probe: a handler before the block of {name} was forgotten");
    }
    ok
}

fn timer_read() -> c_int {
    let Ok(fd) = abi::timerfd::create(abi::clock::CLOCK_MONOTONIC, 0) else {
        return -1;
    };
    let time = |tv_sec| abi::metadata::Timespec { tv_sec, tv_nsec: 0 };
    let set = Spec {
        interval: time(0),
        value: time(3),
    };
    let error = match abi::timerfd::settime(fd, 0, set) {
        Ok(_) => abi::read(fd, &mut [0; 8]).err().unwrap_or(0),
        Err(_) => -1,
    };
    let _ = abi::close(fd);
    error
}

fn signal_read() -> c_int {
    let blocked = 1u64 << (SIGUSR2 - 1);
    let mut old = 0;
    if unsafe { api::pthread_sigmask(SIG_BLOCK, &blocked, &mut old) } != 0 {
        return -1;
    }
    let error = match abi::signalfd::signalfd(-1, blocked, 0) {
        Ok(fd) => {
            let error = abi::read(fd, &mut [0; 128]).err().unwrap_or(0);
            let _ = abi::close(fd);
            error
        }
        Err(_) => -1,
    };
    // The rescue's signal waits: take it before the mask opens.
    let _ = abi::signals::sigtimedwait(
        blocked,
        None,
        Some(abi::metadata::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    );
    if unsafe { api::pthread_sigmask(SIG_SETMASK, &old, ptr::null_mut()) } != 0 {
        return -1;
    }
    error
}

/// A sigwait for SIGUSR2, blocked, whose gap gets a handler that sends it as
/// `sends` says: 0 when the wait took it without help.
fn sent(name: &str, sends: usize) -> bool {
    let blocked = 1u64 << (SIGUSR2 - 1);
    let mut old = 0;
    if unsafe { api::pthread_sigmask(SIG_BLOCK, &blocked, &mut old) } != 0 {
        return false;
    }
    SENDS.store(sends, Ordering::SeqCst);
    let ok = case(name, SIGUSR2, 0, || {
        match abi::signals::sigtimedwait(blocked, None, None) {
            Ok(SIGUSR2) => 0,
            _ => -1,
        }
    });
    // The rescue's signal, sent after a wait that forgot: take it before the
    // mask opens.
    let now = abi::metadata::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let _ = abi::signals::sigtimedwait(blocked, None, Some(now));
    ok && unsafe { api::pthread_sigmask(SIG_SETMASK, &old, ptr::null_mut()) } == 0
}

pub(super) fn run() -> bool {
    let action = SigAction {
        handler: handler as *const () as u64,
        mask: 0,
        flags: 0,
    };
    if unsafe { api::sigaction(SIGUSR1, &action, ptr::null_mut()) } != 0 {
        return failed(2100);
    }
    MAIN.store(ffi::pthread_self(), Ordering::SeqCst);
    let ok = case("sigsuspend", SIGUSR1, EINTR, || abi::signals::suspend(0))
        && case("a sleep", SIGUSR1, EINTR, || {
            abi::threads::sleep::clock_nanosleep(
                abi::clock::CLOCK_MONOTONIC,
                0,
                abi::metadata::Timespec {
                    tv_sec: 3,
                    tv_nsec: 0,
                },
            )
            .err()
            .map_or(0, |(error, _)| error)
        })
        && case("a read of a timerfd", SIGUSR1, EINTR, timer_read)
        && case("a read of a signalfd", SIGUSR2, EINTR, signal_read)
        && sent("a sigwait", 1)
        && sent("a sigwait for the process", 2);
    if ok {
        rt::println!("posix-thread-probe: handlers before a block ok");
    }
    ok && (crate::settled(1) || failed(2101))
}
