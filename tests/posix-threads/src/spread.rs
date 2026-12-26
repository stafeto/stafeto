// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The CPUs of the threads of a process (#1289): threads that compute take the
//! allowed CPUs by turns, a thread of real time stays with its creator, and
//! the mask of `sched_setaffinity` bounds both.

use super::*;

/// The CPUs of a mask the probe tells apart.
const MOST: usize = 8;
/// The steps of the work of one thread, about 40 ms on a real processor.
const WORK: u64 = 20_000_000;

/// The CPU plus one each thread of a round ran on.
static RAN_ON: [AtomicUsize; MOST] = [const { AtomicUsize::new(0) }; MOST];
static ARRIVED: AtomicUsize = AtomicUsize::new(0);
static THREADS: AtomicUsize = AtomicUsize::new(0);
/// The CPU of the thread a thread of the round made.
static BY_A_THREAD: AtomicUsize = AtomicUsize::new(0);

/// Records its CPU and computes until every thread of the round has, so that
/// all of them are alive and runnable at once.
unsafe extern "C" fn together(argument: *mut c_void) -> *mut c_void {
    RAN_ON[argument as usize].store(abi::cpus::current() + 1, Ordering::SeqCst);
    ARRIVED.fetch_add(1, Ordering::SeqCst);
    while ARRIVED.load(Ordering::SeqCst) < THREADS.load(Ordering::SeqCst) {
        core::hint::spin_loop();
    }
    ptr::null_mut()
}

/// Records its CPU and ends: a thread of SCHED_FIFO must not spin for others.
unsafe extern "C" fn once(argument: *mut c_void) -> *mut c_void {
    RAN_ON[argument as usize].store(abi::cpus::current() + 1, Ordering::SeqCst);
    ptr::null_mut()
}

unsafe extern "C" fn records_its_cpu(_: *mut c_void) -> *mut c_void {
    BY_A_THREAD.store(abi::cpus::current() + 1, Ordering::SeqCst);
    ptr::null_mut()
}

unsafe extern "C" fn makes_one(_: *mut c_void) -> *mut c_void {
    let mut child = 0;
    if unsafe {
        ffi::pthread_create(
            &mut child,
            ptr::null(),
            Some(records_its_cpu),
            ptr::null_mut(),
        )
    } == 0
    {
        unsafe { ffi::pthread_join(child, ptr::null_mut()) };
    }
    ptr::null_mut()
}

unsafe extern "C" fn works(_: *mut c_void) -> *mut c_void {
    let mut x = 1u64;
    for n in 0..WORK {
        x = core::hint::black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(n));
    }
    core::hint::black_box(x);
    ptr::null_mut()
}

/// Makes `count` threads of `entry` and joins them; `policy` other than 0
/// gives each its own scheduling, at a level one below main's. The CPUs they
/// recorded, or None when a thread was not made.
fn round(
    count: usize,
    entry: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    policy: i32,
) -> Option<[usize; MOST]> {
    ARRIVED.store(0, Ordering::SeqCst);
    THREADS.store(count, Ordering::SeqCst);
    let mut made = [0; MOST];
    for (n, thread) in made.iter_mut().enumerate().take(count) {
        RAN_ON[n].store(0, Ordering::SeqCst);
        let priority = i32::from(TOP_LEVEL) - 1 + 32 - i32::from(TOP_LEVEL);
        if policy != 0 && abi::sched::next_sched(policy, priority).is_err() {
            return None;
        }
        if unsafe { ffi::pthread_create(thread, ptr::null(), Some(entry), n as *mut c_void) } != 0 {
            // The threads made already wait for this one.
            THREADS.store(n, Ordering::SeqCst);
            return None;
        }
    }
    let mut joined = true;
    for &thread in made.iter().take(count) {
        joined &= unsafe { ffi::pthread_join(thread, ptr::null_mut()) } == 0;
    }
    joined.then(|| core::array::from_fn(|n| RAN_ON[n].load(Ordering::SeqCst).wrapping_sub(1)))
}

/// The mask of the CPUs of the first `count` entries.
fn mask_of(cpus: &[usize; MOST], count: usize) -> u64 {
    cpus.iter().take(count).fold(0, |mask, &cpu| {
        mask | 1u64.checked_shl(cpu as u32).unwrap_or(0)
    })
}

/// The time in ms that `count` threads take to do the work of one each.
fn timed(count: usize) -> Option<u64> {
    let begun = sys::clock_now().ok()?;
    round(count, works, 0)?;
    Some((sys::clock_now().ok()? - begun) / 1_000_000)
}

fn placement() -> bool {
    let all = abi::cpus::allowed();
    let cpus = (all.count_ones() as usize).min(MOST);
    let Some(ran) = round(cpus, together, 0) else {
        return failed(470);
    };
    if mask_of(&ran, cpus) != all {
        rt::println!(
            "posix-thread-probe: spread: {cpus} threads ran on {:?}",
            &ran[..cpus]
        );
        return failed(471);
    }
    rt::println!("posix-thread-probe: spread: {cpus} computing threads on {cpus} CPUs ok");
    let here = abi::cpus::current();
    for policy in [abi::sched::SCHED_FIFO, abi::sched::SCHED_RR] {
        let Some(ran) = round(cpus, once, policy) else {
            return failed(472);
        };
        if ran.iter().take(cpus).any(|&cpu| cpu != here) {
            rt::println!(
                "posix-thread-probe: spread: policy {policy} from CPU {here} ran on {:?}",
                &ran[..cpus]
            );
            return failed(473);
        }
    }
    rt::println!("posix-thread-probe: spread: threads of real time with their creator ok");
    if cpus == 1 {
        return true;
    }
    // Two CPUs away from main's where there are three, else the other one.
    let mut narrow = all & !(1 << here);
    while narrow.count_ones() > 2 {
        narrow &= narrow - 1;
    }
    if abi::cpus::setaffinity(0, &narrow.to_le_bytes()).is_err() {
        return failed(474);
    }
    let count = narrow.count_ones() as usize;
    let ran = round(count, together, 0);
    let real = round(1, once, abi::sched::SCHED_FIFO);
    BY_A_THREAD.store(0, Ordering::SeqCst);
    let nested = round(1, makes_one, 0);
    let child = BY_A_THREAD.load(Ordering::SeqCst).wrapping_sub(1);
    if abi::cpus::setaffinity(0, &all.to_le_bytes()).is_err() {
        return failed(474);
    }
    let (Some(ran), Some(real), Some(_)) = (ran, real, nested) else {
        return failed(475);
    };
    let lowest = narrow.trailing_zeros() as usize;
    if mask_of(&ran, count) != narrow
        || real[0] != lowest
        || narrow.checked_shr(child as u32).unwrap_or(0) & 1 == 0
    {
        rt::println!(
            "posix-thread-probe: spread: mask {narrow:#x}: {:?}, real time {}, of a thread {child}",
            &ran[..count],
            real[0]
        );
        return failed(476);
    }
    rt::println!("posix-thread-probe: spread: the mask bounds the threads ok");
    true
}

pub(super) fn run() -> bool {
    if !placement() || !settle() {
        return false;
    }
    let cpus = (abi::cpus::allowed().count_ones() as usize).min(MOST);
    let (Some(one), Some(many)) = (timed(1), timed(cpus)) else {
        return failed(477);
    };
    // Said for a run on a real processor; an emulator's times prove nothing.
    let speed = (cpus as u64 * one * 100) / many.max(1);
    rt::println!(
        "posix-thread-probe: spread: one thread {one} ms, {cpus} threads {many} ms, speed-up {}.{:02}",
        speed / 100,
        speed % 100
    );
    settle() && one_cpu()
}

/// The stages after this one order their threads by the levels of one CPU
/// (a lower one runs when a higher one waits), so the threads they make stay
/// on their creator's CPU. The mask keeps every CPU: a stage that needs a
/// second one names it with `sched_setaffinity`.
fn one_cpu() -> bool {
    abi::cpus::probe_stay();
    true
}
