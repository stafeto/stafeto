// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The program init starts for the shell image. It spawns `/bin/busybox` as
//! the dialog's getty (5f; a program init starts has no code of its own to
//! fork, one of the loader has), whose file is the one copy of BusyBox in the
//! image, and waits for it. The getty makes a session of its own, opens the
//! console, which becomes the session's controlling terminal with the
//! getty's group in its foreground, puts it in descriptors 0, 1 and 2, sets
//! `TERM` and execs `/bin/ash -i`; the launcher, in another session, waits
//! for it. INTR at the console so reaches the shell and its commands and
//! never the launcher.
//!
//! With a second argument (`/etc/rc`, in the record of a machine that runs
//! boot scripts) the launcher first starts `/bin/ash` on that file, in the
//! background and as a child of its own, so the shell's prompt does not wait
//! for it. The script sets up its own console. The launcher reaps it with the
//! getty.
//!
//! The script runs in the first instance of the record alone
//! (`ServiceArgs::instance` 0): the launcher that init starts again when the
//! shell ends starts the shell and no second boot. A third argument, the
//! public key of the user that init read from the command line, goes to the
//! script as its first.
//!
//! With `--screen` before them (stafeto#1620) the launcher also starts a shell on the screen's
//! terminal, `/dev/pts/8`, and starts it again when it ends.

#![no_std]
#![no_main]

use core::ffi::{c_char, c_int};

// posix-crt starts the process and hands the thread to relibc, which calls
// `main` below.
#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

const SIGKILL: c_int = 9;
const WNOHANG: c_int = 1;

/// The first argument of the getty (BusyBox's own, tests/busybox).
const GETTY: &core::ffi::CStr = c"ash-getty";

unsafe extern "C" {
    fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        actions: *const core::ffi::c_void,
        attr: *const core::ffi::c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn __errno_location() -> *mut c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
    fn sleep(seconds: u32) -> u32;
    static environ: *const *const c_char;
}

/// The argument of the record that asks for a second shell, on the screen's terminal
/// (stafeto#1620).
const SCREEN: &core::ffi::CStr = c"--screen";
/// The other side of the terminal the screen's service holds.
const SCREEN_TTY: &core::ffi::CStr = c"/dev/pts/8";

/// Starts the getty on `terminal`, or on the console; its pid, or None with a line that says
/// why.
fn getty(terminal: Option<&core::ffi::CStr>) -> Option<c_int> {
    let argv = [
        GETTY.as_ptr(),
        terminal.map_or(core::ptr::null(), core::ffi::CStr::as_ptr),
        core::ptr::null(),
    ];
    let mut pid: c_int = 0;
    // SAFETY: the path and the arguments are NUL-terminated and live on; no file actions or
    // attributes (null); environ is relibc's.
    let started = unsafe {
        posix_spawn(
            &mut pid,
            c"/bin/busybox".as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            argv.as_ptr(),
            environ,
        )
    };
    if started != 0 {
        rt::println!("ash-launch: cannot start the getty: error {started}");
        return None;
    }
    Some(pid)
}

fn screen_getty() -> Option<c_int> {
    getty(Some(SCREEN_TTY))
}

/// Starts the getty, which becomes the shell, and waits for it: its exit
/// status, 128 plus the signal that ended it, or 125 when it did not
/// start. `script` is the boot script to run beside it, if the record names
/// one, with `key` as its argument when init gave one.
fn launch_ash(
    script: Option<&core::ffi::CStr>,
    key: Option<&core::ffi::CStr>,
    screen: bool,
) -> c_int {
    const EINTR: c_int = 4;
    // The console of a machine like EC2 shows complete lines only, and the
    // prompt has none: this line says that the shell is on its way.
    rt::println!("ash-launch: ash on tty");
    let rc = script
        .filter(|_| cfg!(feature = "break-rc-every-start") || posix_crt::instance() == 0)
        .map(|script| start_script(script, key));
    // Without a terminal of its own the getty opens the console.
    let Some(pid) = getty(None) else {
        return 125;
    };
    // After the console's shell, so that no way out before this leaves it running.
    let mut on_screen = screen.then(screen_getty).flatten();
    let mut status: c_int = 0;
    // With a script the launcher has two children and takes whichever ends
    // first until the getty has: the script's status is not the shell's.
    let wanted = if rc.is_some() || screen { -1 } else { pid };
    loop {
        // SAFETY: `status` is writable and `wanted` is a child of this process or -1.
        let ended = if screen && on_screen.is_none() {
            // The start of the screen's shell failed: it is tried again a second later.
            // SAFETY: as above; the flag asks for no wait.
            let ended = unsafe { waitpid(wanted, &mut status, WNOHANG) };
            if ended == 0 {
                // SAFETY: no argument but the count of seconds.
                unsafe { sleep(1) };
                on_screen = screen_getty();
                continue;
            }
            ended
        } else {
            // SAFETY: as above.
            unsafe { waitpid(wanted, &mut status, 0) }
        };
        if ended == pid {
            break;
        }
        if on_screen == Some(ended) {
            // The shell on the screen comes back on its own; the serial one goes on. The
            // pause keeps a shell that ends at once from taking the processes and the time the
            // serial one needs: one start a second at most.
            // SAFETY: no argument but the count of seconds.
            unsafe { sleep(1) };
            on_screen = screen_getty();
            continue;
        }
        if ended < 0 {
            // SAFETY: relibc's errno of this thread.
            if unsafe { *__errno_location() } != EINTR {
                // The status of a shell that exited with 125.
                status = 125 << 8;
                break;
            }
        }
    }
    if let Some(screen) = on_screen {
        // The launcher that init starts again starts a screen shell of its own.
        // SAFETY: a signal to a child of this process.
        unsafe { kill(screen, SIGKILL) };
    }
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

/// Starts `/bin/ash` on `script` and does not wait for it: the line it prints
/// says whether it started.
fn start_script(script: &core::ffi::CStr, key: Option<&core::ffi::CStr>) -> c_int {
    // Without a key the list ends at the script.
    let argv = [
        c"ash".as_ptr(),
        script.as_ptr(),
        key.map_or(core::ptr::null(), core::ffi::CStr::as_ptr),
        core::ptr::null(),
    ];
    let mut pid: c_int = 0;
    // SAFETY: as in `launch_ash`.
    let started = unsafe {
        posix_spawn(
            &mut pid,
            c"/bin/busybox".as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            argv.as_ptr(),
            environ,
        )
    };
    if started != 0 {
        rt::println!("ash-launch: cannot start the boot script: error {started}");
    }
    started
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _envp: *mut *mut c_char) -> c_int {
    // SAFETY: relibc gives `argc` NUL-terminated strings at `argv`.
    let argument = |at: usize| {
        (argc > at as isize).then(|| unsafe { core::ffi::CStr::from_ptr(*argv.add(at)) })
    };
    // `--screen` comes first when the record asks for it; the script and the key follow.
    let screen = argument(1) == Some(SCREEN);
    let first = if screen { 2 } else { 1 };
    launch_ash(argument(first), argument(first + 1), screen)
}
