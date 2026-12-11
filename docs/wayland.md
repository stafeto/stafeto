<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> -->

# The Wayland stack

This page is for series 0.8. None of these packages is in an image: they are build packages
(`BUILD_ONLY`), linked into programs. libwayland runs in the guest: `cargo xtask wl-pair` starts a
server and a client of libwayland on relibc (see "The pair probe"). The build scripts,
the package records, the tests and `cargo xtask weston` are in the tree, and `cargo xtask ci`
builds the whole chain on the runner (the group `build`, step "Wayland stack"), so the digest of
the keymap and the generator of xkeyboard-config (Python 3.11 or newer; the script stops with a
message that names the version it found) are checked on Linux. `BUILD_ONLY` in
`xtask/src/packages.rs` names the four packages and keeps them out of every image; it empties when
the series opens.

weston 16.0.2 and the libraries under it, built for programs on relibc (plan G8v). This page
covers the build half: the scripts and what they produce, and the pair probe that runs libwayland
in the guest. The module of the compositor service, the images of weston and its probes have their
own steps; weston does not run in a guest yet.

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
stays undefined that libc.a or libm.a does not define.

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

## The calls libwayland makes

The C library has all of them (the parts of #765), so libwayland and weston build against the
headers and the functions of the sysroot and no stand-in is left: no shim, no header put after the
sysroot's.

| Name | Where it is used | State |
|---|---|---|
| `eventfd` | `src/wayland-server.c:1306` (display termination) | `<sys/eventfd.h>`, a counter held by the pipe service |
| `timerfd_create`, `timerfd_settime` | `src/event-loop.c:267`, `:279`, `:319` (the timers of the loop); `libweston/compositor.c:4290`, `:10576` (the repaint clock) | `<sys/timerfd.h>`, in the library of the process; a set clears the count |
| `signalfd` | `src/event-loop.c:733` (`wl_event_loop_add_signal`); `frontend/main.c` for SIGTERM, SIGUSR2 and SIGCHLD | `<sys/signalfd.h>`; the program blocks the signal before it reads it |
| `memfd_create` and the seals | `src/wayland-shm.c:379`; `shared/os-compatibility.c:197`, `:319` | `config.h` sets `HAVE_MEMFD_CREATE` from libc.a; `F_GET_SEALS` is -1 with EINVAL on a file that is no memfd |
| `flock` | `src/wayland-server.c:1871` (the lock of the socket) | the file service of RAM |
| `mremap` | `src/wayland-shm.c:110` (a pool grows) | resizes and moves a mapping of a memfd, also after the descriptor was closed; ENOSYS for a mapping of a file (a departure): a client built without `memfd_create` that resizes a pool made from a file is disconnected with "failed mremap" until #892 is done |
| `SO_PEERCRED` | `src/wayland-os.c:121`, `src/wayland-server.c:602` | the credentials of the peer at `connect` or `socketpair` |
| SCM_RIGHTS | `src/connection.c` | pipes, sockets, memfds and the files of the file service of RAM (`shm_open` among them) |

## The pair probe

`cargo xtask wl-pair` runs `tests/wl-pair` in QEMU (the crates `tests/wl-pair-server` and
`tests/wl-pair-client`, the init table `table/wayland.rs`). The server is the program init starts:
it makes `/run/user/0` (mode 0700), listens with `wl_display_add_socket_auto` (the lock is an
`flock`), starts the client with `posix_spawn`, checks the pixels of every buffer the client
submits from a pool of `wl_shm` by a CRC-32, runs a timer of 10 ms 50 times on the loop and takes
SIGCHLD and SIGTERM through the signalfds of the loop. The client makes pools of `memfd_create`,
grows one (`ftruncate` and `wl_shm_pool.resize`, which the server answers with `mremap`) and sends
three pools in one message. A run needs `ticks 50 checked N matched N` (N at least 5),
`peer pid matches child: yes` (SO_PEERCRED against the pid of the spawned process), `child exit 0`
and the server's exit with 0. The second mode (`WL_PAIR_FILE`, the argument `file` of the server)
makes the pools from files of the runtime directory that are unlinked at once, which sends a file
of the file service of RAM in SCM_RIGHTS and maps it shared at the server; the pool does not grow
there (`mremap` is for the mappings of a memfd). `cargo xtask wl-pair breaks` runs three deliberate
breaks of the layer: no SO_PEERCRED, `mremap` answering ENOSYS, `F_GET_SEALS` of a file not failing.

## Not covered yet

The subset of the libwayland tests (`tests/*-test.c` of the archive need a harness of their own with
a `fork` for each case and `/proc/self/fd`), `weston --backend=headless` with `weston-simple-shm`,
the module of the backend, the images of weston and the programs of the packages. The program objects
are linked into Rust programs the way the other C programs are: `target/weston/weston.o` has `main`
(`frontend/executable.c`), the clients have theirs.

All the clients of one process tree share the 32 descriptions in flight of their root (`INFLIGHT_PER_ROOT` of the pipe service): a compositor with many clients in one tree meets ETOOMANYREFS when the clients send faster than it reads. Accounting for each client is the scope of #768.
