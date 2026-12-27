// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! BusyBox on relibc: the probe's C main invokes BusyBox's dispatcher.

#![no_std]
#![no_main]

#[cfg(any(
    all(feature = "ash-probe", feature = "ash-interactive"),
    all(feature = "ash-probe", feature = "ls-probe"),
    all(feature = "ash-interactive", feature = "ls-probe"),
    all(feature = "ash-layer", feature = "ash-probe"),
    all(feature = "ash-layer", feature = "ash-interactive"),
    all(feature = "ash-layer", feature = "ls-probe")
))]
compile_error!("choose one BusyBox probe");

#[cfg(all(feature = "ash-interactive", not(feature = "applets")))]
compile_error!("the ash dialog's launcher is a mode of the applets build");

use core::ffi::{c_char, c_int};

// posix-crt starts the process and hands the thread to relibc, which calls
// `main` below.
#[used]
static CRT: extern "C" fn(u64) -> u64 = posix_crt::crt_main;

unsafe extern "C" {
    /// BusyBox's main, renamed when tools/build-busybox.py compiles it.
    fn applets_main(argc: c_int, argv: *const *const c_char) -> c_int;
}

/// The first argument of the launcher: the program init starts for the
/// dialog (its record's own arguments). It spawns `/bin/busybox` as the
/// dialog's getty (5f; a program init starts has no code of its own to
/// fork, one of the loader has), which makes a session of its own, opens
/// the console, which becomes the session's controlling terminal with the
/// getty's group in its foreground, puts it in descriptors 0, 1 and 2 and
/// sets `TERM` and execs `/bin/ash -i`; the launcher, in another session, waits for it.
/// INTR at the console so reaches the shell and its commands and never
/// the launcher.
#[cfg(feature = "ash-interactive")]
const LAUNCHER: &core::ffi::CStr = c"ash-launch";
/// The first argument of the getty.
#[cfg(feature = "ash-interactive")]
const GETTY: &core::ffi::CStr = c"ash-getty";

#[cfg(feature = "ash-interactive")]
unsafe extern "C" {
    fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        actions: *const core::ffi::c_void,
        attr: *const core::ffi::c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn setsid() -> c_int;
    fn usleep(microseconds: u32) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn dup2(old: c_int, new: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn execve(path: *const c_char, argv: *const *const c_char, envp: *const *const c_char)
    -> c_int;
    fn _exit(status: c_int) -> !;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn __errno_location() -> *mut c_int;
    static environ: *const *const c_char;
}

/// The getty: a session of its own, the console as its controlling
/// terminal on 0, 1 and 2, then `/bin/ash -i`; 126 when a step fails, 127
/// when the exec does.
#[cfg(feature = "ash-interactive")]
fn getty(terminal: Option<&core::ffi::CStr>) -> ! {
    const O_RDWR: c_int = 2;
    let argv = [c"ash".as_ptr(), c"-i".as_ptr(), core::ptr::null()];
    // SAFETY: the child of fork, alone in its process; the strings are
    // NUL-terminated and live on; environ is relibc's.
    unsafe {
        if setsid() < 0 {
            _exit(126);
        }
        // The terminal of the screen is there once its service has opened and unlocked it:
        // try for a minute.
        let path = terminal.unwrap_or(c"/dev/console");
        let mut console = open(path.as_ptr(), O_RDWR);
        let mut tries = if terminal.is_some() { 600 } else { 0 };
        while console < 0 && tries > 0 {
            usleep(100_000);
            console = open(path.as_ptr(), O_RDWR);
            tries -= 1;
        }
        if console < 0 {
            _exit(126);
        }
        for fd in 0..3 {
            if dup2(console, fd) < 0 {
                _exit(126);
            }
        }
        if console > 2 {
            close(console);
        }
        // The terminal of the shell's programs (ncurses reads the entry of
        // /usr/share/terminfo): the console is an xterm-compatible terminal.
        // The shell starts with this variable in its environment, which
        // `env A=1 env` of the dialogs must show with the new one.
        if setenv(c"TERM".as_ptr(), c"xterm-256color".as_ptr(), 1) != 0 {
            _exit(126);
        }
        execve(c"/bin/ash".as_ptr(), argv.as_ptr(), environ);
        _exit(127)
    }
}

/// Starts the getty, which becomes the shell, and waits for it: its exit
/// status, 128 plus the signal that ended it, or 125 when it did not
/// start.
#[cfg(feature = "ash-interactive")]
fn launch_ash() -> c_int {
    const EINTR: c_int = 4;
    let argv = [GETTY.as_ptr(), core::ptr::null()];
    let mut pid: c_int = 0;
    // SAFETY: the path and the arguments are NUL-terminated and live on;
    // no file actions or attributes (null); environ is relibc's.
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
        return 125;
    }
    let mut status: c_int = 0;
    // SAFETY: `status` is writable and `pid` is the child of this process.
    while unsafe { waitpid(pid, &mut status, 0) } < 0 {
        // SAFETY: relibc's errno of this thread.
        if unsafe { *__errno_location() } != EINTR {
            return 125;
        }
    }
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

/// BusyBox's dispatcher with the program's own arguments.
#[cfg(feature = "applets")]
#[unsafe(no_mangle)]
extern "C" fn main(argc: isize, argv: *mut *mut c_char, _: *mut *mut c_char) -> c_int {
    #[cfg(feature = "ash-interactive")]
    // SAFETY: relibc's start gives argc strings, so argv[0] exists when
    // argc is above 0.
    if argc > 0 && unsafe { core::ffi::CStr::from_ptr(*argv) } == LAUNCHER {
        return launch_ash();
    }
    #[cfg(feature = "ash-interactive")]
    // SAFETY: as above.
    if argc > 0 && unsafe { core::ffi::CStr::from_ptr(*argv) } == GETTY {
        let terminal = (argc > 1)
            // SAFETY: relibc gives `argc` NUL-terminated strings at `argv`.
            .then(|| unsafe { core::ffi::CStr::from_ptr(*argv.add(1)) });
        getty(terminal);
    }
    // The configuration has no applet named `sh` (the shell is `ash`), and
    // `system`, `popen` and `wordexp` start `/bin/sh` with the name `sh`, a
    // shell's user with the path.
    // SAFETY: as above.
    if argc > 0
        && matches!(
            unsafe { core::ffi::CStr::from_ptr(*argv) }.to_bytes(),
            b"sh" | b"/bin/sh"
        )
    {
        // SAFETY: argv[0] exists; the string is static.
        unsafe { *argv = c"ash".as_ptr().cast_mut() };
    }
    // SAFETY: relibc's start gives argv with argc strings and a final null
    // pointer; BusyBox's dispatcher takes the applet from argv[0].
    unsafe { applets_main(argc as c_int, argv.cast()) }
}

/// The script of the ash probe: the builtins, then the applets on names run
/// inside the shell (5i-5). Each step shows its result: a file read back, a
/// test of existence, a listing, the target of a link and the mode a chmod
/// set. `ls` of a directory shows the nodes of the image and those made while
/// the system runs, so `ls -1 /tmp` (one name a line) comes after `mkdir
/// /tmp/d` and prints the new name; the mode is read from `ls -ld` of the
/// path. The mode has a leading
/// zero because relibc's `strtoul("600", &end, 8)` returns 0 and stops at the
/// first digit, which BusyBox's `chmod` takes for an invalid mode.
#[cfg(feature = "ash-probe")]
const ASH_SCRIPT: &core::ffi::CStr = c"echo shell-ready
echo x > /tmp/a
mv /tmp/a /tmp/b
test -e /tmp/a || echo a-gone
cat /tmp/b
rm /tmp/b
test -e /tmp/b || echo b-gone
mkdir /tmp/d
test -d /tmp/d && echo d-made
ls -1 /tmp
rmdir /tmp/d
test -d /tmp/d || echo d-gone
ln -s b /tmp/l
readlink /tmp/l
touch /tmp/t
chmod 600 /tmp/t
ls -ld /tmp/t > /tmp/o
read mode rest < /tmp/o
echo mode $mode
exit 0";

/// The script of the shell of the layered root (xtask layer-posix ash): a long listing of a directory
/// the layer of the user and the lower set share, reads of a name of each and of a shadowed one, a
/// name the layer deletes, a listing in which the layer hides lower names, a write below `/tmp`, and
/// the program's own file: a write and `mv` of it fail (EROFS, so `mv` does not copy and unlink it)
/// and the file is still there and executable (the C probe starts the program again after such a
/// `rename`: the shell of this probe cannot fork).
/// The long listing reads `/etc/passwd` for the owners' names through the layer service as well.
#[cfg(feature = "ash-layer")]
const ASH_LAYER_SCRIPT: &core::ffi::CStr = c"echo layer-shell-ready
ls -la /etc
cat /etc/layer-lower
cat /etc/layer-own
cat /lower/shadowed
test -e /etc/layer-hidden || echo hidden-gone
ls -1 /many
cd /plain
ls -1
cat a
cd /
echo tmp-bytes > /tmp/f
cat /tmp/f
echo write > /bin/busybox-probe || echo write-refused
mv /bin/busybox-probe /bin/busybox-probe-moved || echo mv-refused
test -e /bin/busybox-probe-moved || echo moved-none
test -x /bin/busybox-probe && echo program-kept
exit 0";

/// The probe's C main: the applet and its arguments of the build's
/// feature, then BusyBox's dispatcher.
#[cfg(not(feature = "applets"))]
#[unsafe(no_mangle)]
extern "C" fn main(_: isize, _: *mut *mut c_char, _: *mut *mut c_char) -> c_int {
    #[cfg(not(any(feature = "ash-probe", feature = "ls-probe", feature = "ash-layer")))]
    let argv = [
        c"busybox".as_ptr(),
        c"cat".as_ptr(),
        c"/etc/motd".as_ptr(),
        core::ptr::null(),
    ];
    #[cfg(feature = "ash-probe")]
    let argv = [
        c"busybox".as_ptr(),
        c"ash".as_ptr(),
        c"-c".as_ptr(),
        ASH_SCRIPT.as_ptr(),
        core::ptr::null(),
    ];
    #[cfg(feature = "ash-layer")]
    let argv = [
        c"busybox".as_ptr(),
        c"ash".as_ptr(),
        c"-c".as_ptr(),
        ASH_LAYER_SCRIPT.as_ptr(),
        core::ptr::null(),
    ];
    #[cfg(feature = "ls-probe")]
    let argv = [
        c"busybox".as_ptr(),
        c"ls".as_ptr(),
        c"-1".as_ptr(),
        c"/".as_ptr(),
        c"/etc".as_ptr(),
        core::ptr::null(),
    ];
    // SAFETY: BusyBox and relibc are statically linked; argv has
    // NUL-terminated strings and a final null pointer.
    let code = unsafe { applets_main((argv.len() - 1) as c_int, argv.as_ptr()) };
    if code == 0 {
        rt::println!("busybox-probe: ok");
    } else {
        rt::println!("busybox-probe: failed {code}");
    }
    code
}
