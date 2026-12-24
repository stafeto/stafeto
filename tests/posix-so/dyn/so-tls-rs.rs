// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! A Rust program with std, dynamically linked against libc.so: `thread_local!`
//! with initial values, zeroes and an alignment above 16 in the main thread, in
//! two threads and in the child of fork, and a destructor at the exit of a
//! thread.

use std::cell::Cell;
use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

#[repr(align(64))]
struct Wide(Cell<u64>);

static DROPPED: AtomicU64 = AtomicU64::new(0);

struct Guard(Cell<u64>);

impl Drop for Guard {
    fn drop(&mut self) {
        DROPPED.fetch_add(self.0.get(), Ordering::SeqCst);
    }
}

thread_local! {
    static NAMED: Cell<u64> = const { Cell::new(0x5a5a) };
    static ZERO: Cell<u64> = const { Cell::new(0) };
    static WIDE: Wide = const { Wide(Cell::new(7)) };
    static LAZY: String = String::from("lazy");
    static GUARD: Guard = const { Guard(Cell::new(0)) };
}

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(status: i32) -> !;
}

fn values() -> (u64, u64, u64) {
    (NAMED.get(), ZERO.get(), WIDE.with(|w| w.0.get()))
}

fn set(n: u64) {
    NAMED.set(n);
    ZERO.set(n + 1);
    WIDE.with(|w| w.0.set(n + 2));
}

fn fresh() {
    assert_eq!(values(), (0x5a5a, 0, 7));
    assert_eq!(WIDE.with(|w| std::ptr::from_ref(w) as usize % 64), 0);
    LAZY.with(|s| assert_eq!(s, "lazy"));
}

// TEMPORARY: the memory charged to the process and its quota.
unsafe extern "C" {
    safe fn stafeto_probe_memory_used() -> u64;
    safe fn stafeto_probe_memory_quota() -> u64;
}

fn diag(at: &str) {
    eprintln!(
        "diag {at}: {} of {}",
        stafeto_probe_memory_used(),
        stafeto_probe_memory_quota()
    );
}

fn main() {
    diag("start");
    fresh();
    set(10);
    let both = Barrier::new(2);
    thread::scope(|scope| {
        let threads = [100, 200].map(|n| {
            let both = &both;
            let small = thread::Builder::new().stack_size(128 << 10);
            let started = small.spawn_scoped(scope, move || {
                fresh();
                set(n);
                GUARD.with(|g| g.0.set(n));
                both.wait();
                assert_eq!(values(), (n, n + 1, n + 2));
            });
            diag(&format!("thread {n}: {:?}", started.as_ref().map(|_| ())));
            started.expect("a thread")
        });
        for t in threads {
            t.join().unwrap();
        }
    });
    assert_eq!(
        DROPPED.load(Ordering::SeqCst),
        300,
        "destructors at thread exit"
    );
    assert_eq!(values(), (10, 11, 12));
    // SAFETY: the process has one thread now; the child ends with _exit.
    let child = unsafe { fork() };
    if child == 0 {
        let good = values() == (10, 11, 12)
            && thread::Builder::new()
                .stack_size(128 << 10)
                .spawn(fresh)
                .is_ok_and(|t| t.join().is_ok())
            && values() == (10, 11, 12);
        // SAFETY: ends the child.
        unsafe { _exit(i32::from(!good)) };
    }
    let mut status = -1;
    // SAFETY: `status` is writable.
    assert_eq!(unsafe { waitpid(child, &mut status, 0) }, child);
    assert_eq!(status, 0, "the child of fork");
    println!("so-tls-rs: ok");
}
