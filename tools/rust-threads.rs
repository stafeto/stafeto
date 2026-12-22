// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! Threads and thread-local storage of a Rust program linked statically
//! against relibc (#1063). Built into the guest's `mio-tests` by
//! tools/event-suites.py; each function is one case of tools/mio-pass.txt.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

thread_local! {
    static COUNTER: Cell<usize> = const { Cell::new(7) };
    static BIG: Cell<[u64; 40]> = const { Cell::new([3; 40]) };
}

static SEEN: AtomicUsize = AtomicUsize::new(0);

pub fn diag() {
    unsafe extern "C" fn handler(_: i32, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
        let uc = ctx.cast::<libc::ucontext_t>();
        let (pc, sp) = ((*uc).uc_mcontext.pc, (*uc).uc_mcontext.sp);
        let tp: usize;
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp);
        let mut b = [0u8; 160];
        let n = {
            use std::io::Write;
            let mut w = &mut b[..];
            let _ = write!(w, "FAULT addr={:#x} pc={:#x} sp={:#x} tp={:#x}\n",
                (*info).si_addr() as usize, pc, sp, tp);
            160 - w.len()
        };
        libc::write(1, b.as_ptr().cast(), n);
        libc::_exit(99);
    }
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGSEGV, &sa, core::ptr::null_mut());
    }
}

pub fn spawn_join() {
    diag();
    let value = thread::spawn(|| 41 + 1).join().unwrap();
    assert_eq!(value, 42);
}

pub fn thread_local_main() {
    COUNTER.with(|c| c.set(c.get() + 1));
    assert_eq!(COUNTER.with(Cell::get), 8);
    assert_eq!(BIG.with(|b| b.get()[39]), 3);
}

pub fn thread_local_in_thread() {
    diag();
    COUNTER.with(|c| c.set(100));
    let seen = thread::spawn(|| {
        let first = COUNTER.with(Cell::get);
        COUNTER.with(|c| c.set(first + 1));
        (first, COUNTER.with(Cell::get), BIG.with(|b| b.get()[39]))
    })
    .join()
    .unwrap();
    assert_eq!(seen, (7, 8, 3));
    assert_eq!(COUNTER.with(Cell::get), 100);
}

pub fn many_threads() {
    let handles: Vec<_> = (0..16)
        .map(|i| {
            // Stacks of 2 MiB, Rust's default: the layer's stacks are lazy objects, so the
            // process's quota pays for the pages a thread touches.
            thread::Builder::new()
                .stack_size(2 << 20)
                .spawn(move || {
                    COUNTER.with(|c| c.set(c.get() + i));
                    SEEN.fetch_add(COUNTER.with(Cell::get), Ordering::SeqCst);
                })
                .unwrap()
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(SEEN.load(Ordering::SeqCst), 16 * 7 + 120);
}

fn say(s: &str) {
    unsafe { libc::write(1, s.as_ptr().cast(), s.len()) };
}

pub fn raw_pthread() {
    diag();
    extern "C" fn body(_: *mut libc::c_void) -> *mut libc::c_void {
        say("in thread\n");
        core::ptr::null_mut()
    }
    unsafe {
        let mut t: libc::pthread_t = core::mem::zeroed();
        say("creating\n");
        let r = libc::pthread_create(&mut t, core::ptr::null(), body, core::ptr::null_mut());
        say("created\n");
        assert_eq!(r, 0);
        libc::pthread_join(t, core::ptr::null_mut());
        say("joined\n");
    }
}

pub fn sigaction_layout() {
    static GOT: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn handler(sig: i32, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
        GOT.store(1000 + sig as usize + usize::from(!info.is_null()), Ordering::SeqCst);
    }
    unsafe {
        let mut sa: libc::sigaction = core::mem::zeroed();
        sa.sa_sigaction = handler as usize;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        assert_eq!(libc::sigaction(libc::SIGUSR1, &sa, core::ptr::null_mut()), 0);
        let mut old: libc::sigaction = core::mem::zeroed();
        assert_eq!(libc::sigaction(libc::SIGUSR1, core::ptr::null(), &mut old), 0);
        assert_eq!(old.sa_sigaction, handler as usize);
        assert_eq!(old.sa_flags & (libc::SA_SIGINFO | libc::SA_ONSTACK), libc::SA_SIGINFO | libc::SA_ONSTACK);
        libc::raise(libc::SIGUSR1);
    }
    assert_eq!(GOT.load(Ordering::SeqCst), 1000 + libc::SIGUSR1 as usize + 1);
}

extern "C" {
    fn pthread_attr_getdetachstate(attr: *const libc::pthread_attr_t, state: *mut i32) -> i32;
}

pub fn detachstate() {
    unsafe {
        let mut attr: libc::pthread_attr_t = core::mem::zeroed();
        assert_eq!(libc::pthread_attr_init(&mut attr), 0);
        let mut state = -1;
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut state), 0);
        assert_eq!(state, libc::PTHREAD_CREATE_JOINABLE);
        assert_eq!(libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED), 0);
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut state), 0);
        assert_eq!(state, libc::PTHREAD_CREATE_DETACHED);
        assert_eq!(libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_JOINABLE), 0);
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut state), 0);
        assert_eq!(state, libc::PTHREAD_CREATE_JOINABLE);
        // A joinable attribute gives a thread that joins.
        extern "C" fn body(_: *mut libc::c_void) -> *mut libc::c_void { 5 as *mut _ }
        let mut t: libc::pthread_t = core::mem::zeroed();
        assert_eq!(libc::pthread_create(&mut t, &attr, body, core::ptr::null_mut()), 0);
        let mut ret = core::ptr::null_mut();
        assert_eq!(libc::pthread_join(t, &mut ret), 0);
        assert_eq!(ret as usize, 5);
        assert_eq!(libc::pthread_attr_destroy(&mut attr), 0);
    }
}
