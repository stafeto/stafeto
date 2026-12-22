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

// Waits of std (stafeto#1077): std sleeps on futex(FUTEX_WAIT_BITSET) with an absolute
// deadline. When relibc answers ENOSYS, std takes it for a wake and loops, so a thread that waits
// 100 ms uses the processor for 100 ms. The cases measure the CPU time of the waiter.

fn thread_cpu_ns() -> u64 {
    let mut t: libc::timespec = unsafe { core::mem::zeroed() };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) }, 0);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// The most CPU time a waiter of 100 ms may use.
const WAIT_CPU_LIMIT_NS: u64 = 20_000_000;

pub fn futex_mutex_wait() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    let mutex = Arc::new(Mutex::new(0));
    let held = mutex.lock().unwrap();
    let other = mutex.clone();
    let waiter = thread::spawn(move || {
        let before = thread_cpu_ns();
        *other.lock().unwrap() += 1;
        thread_cpu_ns() - before
    });
    thread::sleep(Duration::from_millis(100));
    drop(held);
    let used = waiter.join().unwrap();
    assert!(used < WAIT_CPU_LIMIT_NS, "the waiter of a Mutex used {used} ns of CPU in 100 ms");
    assert_eq!(*mutex.lock().unwrap(), 1);
}

pub fn futex_condvar_timeout() {
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;
    let pair = (Mutex::new(false), Condvar::new());
    let before = thread_cpu_ns();
    let (guard, result) = pair
        .1
        .wait_timeout_while(pair.0.lock().unwrap(), Duration::from_millis(100), |ready| !*ready)
        .unwrap();
    let used = thread_cpu_ns() - before;
    assert!(result.timed_out() && !*guard);
    assert!(used < WAIT_CPU_LIMIT_NS, "a Condvar wait of 100 ms used {used} ns of CPU");
}

pub fn futex_park_timeout() {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let before = thread_cpu_ns();
    thread::park_timeout(Duration::from_millis(100));
    let used = thread_cpu_ns() - before;
    assert!(start.elapsed() >= Duration::from_millis(90), "the park ended early");
    assert!(used < WAIT_CPU_LIMIT_NS, "park_timeout of 100 ms used {used} ns of CPU");
}

pub fn futex_wake_bitset() {
    // The mask of every bit wakes and waits; another mask is EINVAL.
    let word = std::sync::atomic::AtomicU32::new(0);
    let addr = word.as_ptr();
    unsafe {
        let wake = |mask: u32| {
            libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAKE_BITSET | libc::FUTEX_PRIVATE_FLAG,
                1, core::ptr::null::<libc::timespec>(), core::ptr::null::<u32>(), mask)
        };
        assert_eq!(wake(u32::MAX), 0);
        assert_eq!(wake(1), -1);
        assert_eq!(*libc::__errno_location(), libc::EINVAL);
        // A wait whose value differs from the word is EAGAIN.
        let r = libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAIT_BITSET | libc::FUTEX_PRIVATE_FLAG,
            1u32, core::ptr::null::<libc::timespec>(), core::ptr::null::<u32>(), u32::MAX);
        assert_eq!((r, *libc::__errno_location()), (-1, libc::EAGAIN));
        // A deadline in the past ends at once with ETIMEDOUT.
        let past = libc::timespec { tv_sec: 0, tv_nsec: 1 };
        let r = libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAIT_BITSET | libc::FUTEX_PRIVATE_FLAG,
            0u32, &past, core::ptr::null::<u32>(), u32::MAX);
        assert_eq!((r, *libc::__errno_location()), (-1, libc::ETIMEDOUT));
    }
}

// The padding of struct msghdr and struct cmsghdr (stafeto#1114): musl's msg_iovlen and
// msg_controllen are 4 bytes and cmsg_len is 4 bytes, each followed by 4 bytes a program may leave
// as they are. The case fills them with 0xff.
pub fn msghdr_padding() {
    assert_eq!(core::mem::size_of::<libc::msghdr>(), 56);
    assert_eq!(core::mem::size_of::<libc::cmsghdr>(), 16);
    unsafe {
        let mut pair = [0i32; 2];
        assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()), 0);
        let mut pipe = [0i32; 2];
        assert_eq!(libc::pipe(pipe.as_mut_ptr()), 0);
        let rubbish = |at: *mut u8, offset: usize| at.add(offset).cast::<u32>().write_unaligned(u32::MAX);

        let mut byte = *b"x";
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut control = [0u64; 8];
        let mut message: libc::msghdr = core::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(4) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        libc::CMSG_DATA(header).cast::<i32>().write_unaligned(pipe[0]);
        // iovlen at 24 and controllen at 40 are followed by 4 bytes of padding; cmsg_len at 0.
        rubbish(core::ptr::addr_of_mut!(message).cast(), 28);
        rubbish(core::ptr::addr_of_mut!(message).cast(), 44);
        rubbish(header.cast(), 4);
        assert_eq!(libc::sendmsg(pair[0], &message, 0), 1);

        let mut got = [0u8; 1];
        let mut iov = libc::iovec { iov_base: got.as_mut_ptr().cast(), iov_len: 1 };
        let mut control = [0xffu64; 8];
        let mut message: libc::msghdr = core::mem::zeroed();
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(4) as _;
        rubbish(core::ptr::addr_of_mut!(message).cast(), 28);
        rubbish(core::ptr::addr_of_mut!(message).cast(), 44);
        assert_eq!(libc::recvmsg(pair[1], &mut message, 0), 1);
        assert_eq!(got, *b"x");
        let header = libc::CMSG_FIRSTHDR(&message);
        assert!(!header.is_null());
        assert_eq!(((*header).cmsg_level, (*header).cmsg_type), (libc::SOL_SOCKET, libc::SCM_RIGHTS));
        assert_eq!((*header).cmsg_len as u32, libc::CMSG_LEN(4));
        let fd = libc::CMSG_DATA(header).cast::<i32>().read_unaligned();
        assert!(fd > 2 && libc::fcntl(fd, libc::F_GETFD) >= 0, "no descriptor came: {fd}");
    }
}

// The locale of a program (stafeto#1105): one that never calls setlocale is in the single-byte
// "C" locale as in musl, and setlocale(LC_ALL, "") with LC_ALL, LC_CTYPE and LANG unset takes
// "C.UTF-8", where MB_CUR_MAX is 4 and a two-byte character is one wide character.
extern "C" {
    fn __ctype_get_mb_cur_max() -> usize;
    fn mbrtowc(wc: *mut u32, s: *const u8, n: usize, state: *mut libc::c_void) -> usize;
}

pub fn locale_default() {
    unsafe {
        assert_eq!(__ctype_get_mb_cur_max(), 1, "no setlocale: the locale C");
        for name in [c"LC_ALL", c"LC_CTYPE", c"LANG"] {
            libc::unsetenv(name.as_ptr());
        }
        assert!(!libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null());
        assert_eq!(__ctype_get_mb_cur_max(), 4, "setlocale(LC_ALL, \"\") with an empty environment");
        let mut wc = 0u32;
        // The Cyrillic small letter de, U+0434.
        let n = mbrtowc(&mut wc, b"\xd0\xb4".as_ptr(), 2, core::ptr::null_mut());
        assert_eq!((n, wc), (2, 0x434));
        assert!(!libc::setlocale(libc::LC_ALL, c"C".as_ptr()).is_null());
        assert_eq!(__ctype_get_mb_cur_max(), 1);
        // A name the program gives and no data has is refused (POSIX; libc++ throws on it):
        // newlocale is NULL with ENOENT, setlocale is NULL and leaves the locale as it was.
        *libc::__errno_location() = 0;
        assert!(libc::newlocale(0x7fff_ffff, c"xx_XX.UTF-8".as_ptr(), core::ptr::null_mut()).is_null());
        assert_eq!(*libc::__errno_location(), libc::ENOENT);
        assert!(libc::setlocale(libc::LC_ALL, c"xx_XX.UTF-8".as_ptr()).is_null());
        assert_eq!(__ctype_get_mb_cur_max(), 1);
        for known in [c"C", c"POSIX", c"C.UTF-8", c"C.utf8"] {
            let l = libc::newlocale(0x7fff_ffff, known.as_ptr(), core::ptr::null_mut());
            assert!(!l.is_null());
            libc::freelocale(l);
            assert!(!libc::setlocale(libc::LC_ALL, known.as_ptr()).is_null());
        }
        assert!(!libc::setlocale(libc::LC_ALL, c"C".as_ptr()).is_null());
        // A name from the environment with no data is kept with the encoding UTF-8, as in musl.
        libc::setenv(c"LANG".as_ptr(), c"ru_RU".as_ptr(), 1);
        assert!(!libc::setlocale(libc::LC_ALL, c"".as_ptr()).is_null());
        assert_eq!(__ctype_get_mb_cur_max(), 4);
        libc::unsetenv(c"LANG".as_ptr());
        assert!(!libc::setlocale(libc::LC_ALL, c"C".as_ptr()).is_null());
        // The locale of a thread: newlocale keeps the encoding of C.UTF-8, and a locale made
        // without LC_CTYPE takes that of its base. duplocale of the global locale is a copy.
        let utf8 = libc::newlocale(0x7fff_ffff, c"C.UTF-8".as_ptr(), core::ptr::null_mut());
        assert!(!utf8.is_null());
        assert!(!libc::setlocale(libc::LC_ALL, c"C".as_ptr()).is_null());
        let old = libc::uselocale(utf8);
        assert_eq!(__ctype_get_mb_cur_max(), 4, "newlocale(C.UTF-8) then uselocale");
        let numeric = libc::newlocale(libc::LC_NUMERIC_MASK, c"C".as_ptr(), utf8);
        assert!(!numeric.is_null());
        libc::uselocale(numeric);
        assert_eq!(__ctype_get_mb_cur_max(), 4, "a locale without LC_CTYPE keeps the base encoding");
        libc::uselocale(old);
        libc::freelocale(numeric);
        assert!(!libc::setlocale(libc::LC_ALL, c"C.UTF-8".as_ptr()).is_null());
        let copy = libc::duplocale((-1isize as libc::locale_t));
        libc::setlocale(libc::LC_ALL, c"C".as_ptr());
        libc::uselocale(copy);
        assert_eq!(__ctype_get_mb_cur_max(), 4, "duplocale(LC_GLOBAL_LOCALE) copies the global locale");
        libc::uselocale((-1isize as libc::locale_t));
    }
}

// The names added before the freeze of series 0.10 (#1072): the ones that do real work.
extern "C" {
    fn mempcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn clearenv() -> i32;
    fn gettid() -> i32;
    fn dn_skipname(s: *const u8, end: *const u8) -> i32;
    fn dn_expand(base: *const u8, end: *const u8, src: *const u8, dest: *mut u8, space: i32) -> i32;
    fn sendmmsg(fd: i32, v: *mut u8, n: u32, flags: u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn inotify_init() -> i32;
    fn getxattr(p: *const u8, n: *const u8, v: *mut u8, s: usize) -> isize;
}

pub fn names_batch() {
    unsafe {
        let mut d = [0u8; 8];
        let end = mempcpy(d.as_mut_ptr(), b"abc".as_ptr(), 3);
        assert_eq!(end as usize - d.as_ptr() as usize, 3);
        libc::setenv(c"A".as_ptr(), c"1".as_ptr(), 1);
        assert_eq!(clearenv(), 0);
        assert!(libc::getenv(c"A".as_ptr()).is_null());
        assert!(gettid() > 0);
        // 3 www 7 example 3 com 0, then a pointer to offset 0.
        let msg = b"\x03www\x07example\x03com\x00\xc0\x00";
        let end = msg.as_ptr().add(msg.len());
        assert_eq!(dn_skipname(msg.as_ptr(), end), 17);
        assert_eq!(dn_skipname(msg.as_ptr().add(17), end), 2);
        let mut out = [0u8; 64];
        assert_eq!(dn_expand(msg.as_ptr(), end, msg.as_ptr().add(17), out.as_mut_ptr(), 64), 2);
        assert_eq!(&out[..15], b"www.example.com");
        assert_eq!(out[15], 0);
        // A pointer that points at itself is a loop.
        let looped = [0xc0u8, 0x00];
        assert_eq!(dn_expand(looped.as_ptr(), looped.as_ptr().add(2), looped.as_ptr(), out.as_mut_ptr(), 64), -1);
        // The calls the system cannot do fail and say so.
        assert_eq!(prctl(15), -1);
        assert_eq!(*libc::__errno_location(), libc::ENOSYS);
        assert_eq!(inotify_init(), -1);
        assert_eq!(getxattr(c"/".as_ptr().cast(), c"user.a".as_ptr().cast(), out.as_mut_ptr(), 8), -1);
        assert_eq!(*libc::__errno_location(), libc::ENOTSUP);
        // sendmmsg of two datagrams over a socket pair.
        let mut sv = [0i32; 2];
        assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()), 0);
        let mut iov = [
            libc::iovec { iov_base: b"one".as_ptr() as *mut _, iov_len: 3 },
            libc::iovec { iov_base: b"three".as_ptr() as *mut _, iov_len: 5 },
        ];
        let mut vec: [libc::mmsghdr; 2] = core::mem::zeroed();
        for i in 0..2 {
            vec[i].msg_hdr.msg_iov = &mut iov[i];
            vec[i].msg_hdr.msg_iovlen = 1;
        }
        assert_eq!(sendmmsg(sv[0], vec.as_mut_ptr().cast(), 2, 0), 2);
        assert_eq!((vec[0].msg_len, vec[1].msg_len), (3, 5));
        let mut got = [0u8; 8];
        assert_eq!(libc::recv(sv[1], got.as_mut_ptr().cast(), 8, 0), 3);
        assert_eq!(libc::recv(sv[1], got.as_mut_ptr().cast(), 8, 0), 5);
        libc::close(sv[0]);
        libc::close(sv[1]);
    }
}
