<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> -->

# The Wayland stack

This page is for series 0.8. None of these packages is in the 0.7 image or in any image: weston
cannot start before steps 1 and 2 of plan G8v add the system calls it needs. The build scripts,
the package records, the tests and `cargo xtask weston` are in the tree, and `cargo xtask ci`
builds the whole chain on the runner (the group `build`, step "Wayland stack"), so the digest of
the keymap and the generator of xkeyboard-config (Python 3.11 or newer; the script stops with a
message that names the version it found) are checked on Linux. `BUILD_ONLY` in
`xtask/src/packages.rs` names the four packages and keeps them out of every image; it empties when
the series opens.

weston 16.0.2 and the libraries under it, built for programs on relibc (plan G8v). This page
covers the build half: the scripts, what they produce, what the C library still lacks and where
each missing function is used. The guest half (the system calls the plan adds in its steps 1 and 2,
the module of the compositor service, the images and the probes) has its own steps; nothing here
runs in a guest yet.

## What is built

`cargo xtask weston` runs the scripts in this order, each against the sysroot of relibc
(`cargo xtask relibc` first) and with no meson. The file lists are those of the meson.build files
of the archives, and `python3 tools/test_build_<name>.py` compares each list with the archive.

| Script | Package | Output in `target/` |
|---|---|---|
| `tools/build-libffi.py` | `libffi` 3.8.1 | `libffi/libffi.a`, the headers `ffi.h` and `ffitarget.h` |
| `tools/build-wayland.py` | `wayland` 1.26.0 (and wayland-protocols 1.50) | `wayland/lib/libwayland-{server,client}.a`, `wayland/host/wayland-scanner`, the XML of the extensions in `wayland/protocols`, the objects `wayland/wl-pair-{server,client}.o` |
| `tools/build-xkbcommon.py` | `xkbcommon` 1.13.2 (and xkeyboard-config 2.49 at build time) | `xkbcommon/lib/libxkbcommon.a`, `xkbcommon/keymap-us.xkb` |
| `tools/build-pixman.py --posix` | `pixman` 0.46.4, second build | `pixman-posix/libpixman.a` |
| `tools/build-weston.py` | `weston` 16.0.2 (and libdrm 2.4.133 for two headers and one function) | `weston/lib/*.a`, the objects `weston/weston.o`, `weston/weston-simple-shm.o`, `weston/weston-simple-damage.o` |

Every archive is fetched with its SHA-256 checked (the values are in the packages records and at
the top of each script). A second run from a clean tree gives the same bytes in every archive and
object. `wayland-scanner` is built for the machine that builds it, from the same archive, with the
expat of the host.

Each program is one joined relocatable object: its own objects and the libraries it needs, resolved
against each other, so that what stays undefined is the C library's. The build stops when a name
stays undefined that libc.a, libm.a or the local shim does not define.

## Decisions of the build

- weston links its modules statically. `ports/weston/stafeto/modules.c` is the table that maps a
  module file and an entry point to a function of the program, and
  `ports/weston/patches/modules.patch` makes `weston_load_module` ask the table before it calls
  `dlopen`. Each module's entry point gets its own name with a `-D` flag at compile time
  (`weston_backend_init_headless`, `wet_shell_init_kiosk`). The backend of stafeto is a weak
  reference in the table until its module exists.
- The head program (`frontend/main.c`) compiles without libinput, libevdev and libdisplay-info:
  `ports/weston/patches/frontend.patch` puts what uses them under `BUILD_DRM_COMPOSITOR`, which this
  build never defines, and adds the kind of backend `stafeto` with its loader.
- `ports/weston/patches/headless-pixman.patch` puts the GL, Vulkan and output-decoration paths of the
  headless backend under `ENABLE_EGL` and `ENABLE_VULKAN`, the macros the head program already
  uses; a build with the pixman renderer needs no cairo.
- `ports/weston/patches/log-scope.patch` replaces the stdio stream of a log scope, which weston makes
  with `fopencookie`, by a direct write to the subscribers. relibc has no `fopencookie`, and every
  log scope of weston needs one; the function that handed the stream out
  (`weston_log_scope_stream`) answers NULL, and its only callers are in the DRM backend.
- The key codes come from a header of the evdev interface under BSD-2-Clause (its origin is named
  in `packages/weston.toml`), fetched at a pinned commit with its SHA-256 checked, and put under
  the name `linux/input-event-codes.h`; the licence text of its header is in the notices of the
  package.
- The us keymap is compiled at build time by the host tool `xkbcli-compile-keymap` of the same
  libxkbcommon archive, from the data of xkeyboard-config 2.49. The archive of the tag has no rules
  file (the `evdev` file is generated from `rules/rules.in`), so the script runs the generator of
  that archive with the options of its `rules/meson.build`. The digest of the output is pinned in
  `tools/build-xkbcommon.py`.
- `libwayland` is built as two archives, one for programs that serve and one for programs that
  connect, because both hold `wayland-util.c`, `connection.c` and `wayland-os.c`. The patch
  `ports/wayland/patches/0001-fds-out-eight.patch` sets the descriptors in one message to 8.
- The package records `libffi`, `wayland`, `xkbcommon` and `weston` install no file. libffi,
  wayland and xkbcommon are named in `build_depends`, and the four are in `BUILD_ONLY` of
  `xtask/src/packages.rs`, so no image lists them, no image build runs their scripts and the limit `IMAGE_MAX` of the package service stays at 32.

## What the C library lacks

The sysroot of relibc at the commit of `tools/build-relibc.py` has no `eventfd`, `timerfd_create`,
`timerfd_settime`, `signalfd` or `memfd_create`, and answers ENOSYS from `flock` and from `mremap` of a mapping that is no memfd's.
The names are not added to libc. Where the link needs one, the port gives a local shim:

| Name | Where it is used | State in this build |
|---|---|---|
| `eventfd` | `src/wayland-server.c:1306` (display termination); the module thread of the stafeto backend | shim `ports/wayland/shim/eventfd.c`, ENOSYS |
| `timerfd_create`, `timerfd_settime` | `src/event-loop.c:267`, `:279`, `:319` (the timers of the loop); `libweston/compositor.c:4290`, `:10576` (the repaint clock of weston) | shims, ENOSYS |
| `signalfd` | `src/event-loop.c:733` (`wl_event_loop_add_signal`); `frontend/main.c` for SIGTERM, SIGUSR2 and SIGCHLD | shim, ENOSYS |
| `memfd_create` and the seals (`F_ADD_SEALS`, `F_GET_SEALS`, `F_SEAL_*`, `MFD_*`) | `src/wayland-shm.c:379` (under `HAVE_MEMFD_CREATE`); `shared/os-compatibility.c:197`, `:319` | no call is built: `config.h` sets `HAVE_MEMFD_CREATE` only when libc.a defines the function, and the header of the seals must come with it |
| `flock` | `src/wayland-server.c:1871` (the lock of the socket) | defined, answers ENOSYS: a server cannot start |
| `mremap` | `src/wayland-shm.c:110` (a pool grows) | defined: resizes and moves a mapping of a memfd while the process holds a descriptor of it (the server of libwayland closes its descriptor of a pool right after `mmap`, so a growth of a pool needs the descriptor kept or the mapping asked again); ENOSYS for other mappings |
| `SO_PEERCRED` through `getsockopt` | `src/wayland-os.c:121`, `src/wayland-server.c:602` | the macro and `struct ucred` exist; the service must answer |

The shim headers `<sys/eventfd.h>`, `<sys/timerfd.h>` and `<sys/signalfd.h>` of
`ports/wayland/include` follow the values and layouts of Linux. The scripts put that directory after
the sysroot's headers (`-idirafter`), so the headers of relibc win as soon as they exist, and
`libwayland-shim.a` is built only for the names libc.a lacks. When step 2 lands, the directories
`ports/wayland/include/sys` and `ports/wayland/shim` and the `-idirafter` flags go away.

`target/wayland/missing-symbols.txt` and `target/weston/missing-symbols.txt` list the names a build
found missing, with their places.

## Not covered yet

The probes need the guest: `wl-pair` (tests/wl-pair has the sources, which build and link as
objects), the subset of the libwayland tests, `weston --backend=headless` with `weston-simple-shm`,
the module of the backend, the images, the entries of the init table and the programs of the
packages. The program objects are linked into Rust programs the way the other C programs are:
`target/weston/weston.o` has `main` (`frontend/executable.c`), the clients have theirs.
