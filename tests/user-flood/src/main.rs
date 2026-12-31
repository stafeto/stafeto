// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The flood of the probe `user-flood` (`cargo xtask user-flood`, stafeto#1825): a program of an
//! ordinary user (its record in init's table is not root, which it checks) whose threads on CPUs 1 to 3 send a cheap request to
//! one service, over and over, with no pause: QUERY to the process service, GET to the clock
//! service, a FillCancel with nothing to cancel to the entropy service. The control is threads
//! that spin and send nothing. Each phase runs between two times of the counter fixed before its
//! threads start, and the line of the phase names them, so that the victim of the probe (tests/svc,
//! role `V`) and the probe can set their figures beside it.

#![no_std]
#![no_main]

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use rt::handle::Channel;
use rt::{Handle, println, sys, time};

#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

unsafe extern "C" {
    fn getuid() -> u32;
    fn pthread_create(
        thread: *mut *mut c_void,
        attr: *const c_void,
        entry: extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> c_int;
    fn pthread_join(thread: *mut c_void, value: *mut *mut c_void) -> c_int;
}

const MS: u64 = 1_000_000;
/// The CPUs past CPU 0 of a machine of four CPUs.
const OTHERS: usize = 3;
const THREADS: usize = 4 * OTHERS;
/// From the line of a phase to its start: the time its threads have to be made.
const LEAD_NS: u64 = 1000 * MS;
/// The length of a phase.
const PHASE_NS: u64 = 2000 * MS;

#[derive(Clone, Copy)]
enum Kind {
    Spin,
    Posix,
    Clock,
    Entropy,
}

/// The phases, with the threads on each CPU of each.
const PHASES: [(&str, Kind, usize); 9] = [
    ("quiet", Kind::Spin, 0),
    ("spin-1", Kind::Spin, 1),
    ("posix-1", Kind::Posix, 1),
    ("clock-1", Kind::Clock, 1),
    ("entropy-1", Kind::Entropy, 1),
    ("spin-4", Kind::Spin, 4),
    ("posix-4", Kind::Posix, 4),
    ("clock-4", Kind::Clock, 4),
    ("entropy-4", Kind::Entropy, 4),
];

static FROM: AtomicU64 = AtomicU64::new(0);
static TO: AtomicU64 = AtomicU64::new(0);
/// The requests of the phase that got a reply.
static ANSWERED: AtomicU64 = AtomicU64::new(0);

fn now_ns() -> u64 {
    time::ticks_to_ns(time::now())
}

/// One request of `kind`; whether a reply came.
fn ask(kind: Kind) -> bool {
    match kind {
        Kind::Spin => false,
        Kind::Posix => posix_abi::process::client().query().is_ok(),
        Kind::Clock => posix_abi::clock::session().is_some_and(|session| {
            sys::send(session, &proto_clock::Method::Get.header().bytes()).is_ok()
        }),
        Kind::Entropy => posix_abi::random::session().is_some_and(|raw| {
            let session: core::mem::ManuallyDrop<Handle<Channel>> = Handle::borrowed(raw);
            sys::send(
                &session,
                &proto_entropy::Method::FillCancel.header().bytes(),
            )
            .is_ok()
        }),
    }
}

extern "C" fn sender(arg: *mut c_void) -> *mut c_void {
    let kind = PHASES[arg as usize].1;
    while now_ns() < FROM.load(Relaxed) {
        core::hint::spin_loop();
    }
    let to = TO.load(Relaxed);
    let mut answered = 0;
    while now_ns() < to {
        if matches!(kind, Kind::Spin) {
            core::hint::spin_loop();
        } else {
            answered += u64::from(ask(kind));
        }
    }
    ANSWERED.fetch_add(answered, Relaxed);
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
extern "C" fn main(_: c_int, _: *const *const c_char, _: *const *const c_char) -> c_int {
    // SAFETY: getuid takes nothing and cannot fail.
    let uid = unsafe { getuid() };
    if uid == 0 {
        println!("user-flood: the program runs as root");
        return 1;
    }
    println!("user-flood: user {uid}");
    for (i, (name, _, each)) in PHASES.iter().enumerate() {
        let from = now_ns() + LEAD_NS;
        FROM.store(from, Relaxed);
        TO.store(from + PHASE_NS, Relaxed);
        ANSWERED.store(0, Relaxed);
        let mut threads = [core::ptr::null_mut(); THREADS];
        let count = each * OTHERS;
        for (at, thread) in threads.iter_mut().take(count).enumerate() {
            // The threads made after the mask is set go to the CPUs it allows.
            let mask = (1u64 << (1 + at % OTHERS)).to_ne_bytes();
            if posix_abi::cpus::setaffinity(0, &mask).is_err()
                // SAFETY: the entry takes the number of a phase as its argument.
                || unsafe {
                    pthread_create(thread, core::ptr::null(), sender, i as *mut c_void)
                } != 0
            {
                println!("user-flood: no thread on CPU {}", 1 + at % OTHERS);
                return 1;
            }
        }
        while now_ns() < from + PHASE_NS {
            // The main thread has nothing to do until the phase ends.
            // SAFETY: a pause of the thread.
            unsafe { usleep(100_000) };
        }
        for thread in threads.iter().take(count) {
            // SAFETY: each thread was made above and is joined once.
            unsafe { pthread_join(*thread, core::ptr::null_mut()) };
        }
        println!(
            "user-flood: phase {name} from {} to {} answered {}",
            from / MS,
            (from + PHASE_NS) / MS,
            ANSWERED.load(Relaxed)
        );
    }
    println!("user-flood: over");
    0
}

unsafe extern "C" {
    fn usleep(useconds: u32) -> c_int;
}
