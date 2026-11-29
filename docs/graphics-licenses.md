<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> -->

# Licences of the graphics stack

What a program that draws with EGL and OpenGL ES links, and what the test
images carry. The licence texts travel with each build (`target/mesa/NOTICES`,
`target/libcxx` licence files, `target/deqp/NOTICES`); this page lists them.

| Component | Version | Licence (SPDX) | Where | In a release |
|---|---|---|---|---|
| Mesa (softpipe, EGL, OpenGL ES) | 26.3.1 | MIT, with Apache-2.0, BSL-1.0, BSD-2-Clause, BSD-3-Clause, HPND-sell-variant and public-domain files | `packages/mesa.toml`, `tools/build-mesa.py`, `target/mesa/NOTICES` | linked into programs (the package installs no file) |
| Platform of stafeto in Mesa | this repository | MIT | `ports/mesa/stafeto`, `ports/mesa/patches` | linked |
| libdrm | 2.4.133 | MIT | fetched by `tools/build-mesa.py`, SHA-256 checked | linked (the parts Mesa calls) |
| Khronos headers `egl.h`, `eglext.h`, `eglplatform.h`, `gl2platform.h`, `gl3platform.h` | as in Mesa 26.3.1 | Apache-2.0 | `target/mesa/include` | with the programs' sources |
| Khronos headers `gl2.h`, `gl3.h`, `gl2ext.h` and the other OpenGL ES headers | as in Mesa 26.3.1 | MIT | `target/mesa/include` | with the programs' sources |
| `KHR/khrplatform.h` | as in Mesa 26.3.1 | MIT-style text of its own header | `target/mesa/include` | with the programs' sources |
| weston, libweston, kiosk-shell, weston-simple-shm, weston-simple-damage | 16.0.2 | MIT | `packages/weston.toml`, `tools/build-weston.py` | linked into programs (the package installs no file yet) |
| libwayland (server and client), wayland-scanner (host) | 1.26.0 | MIT | `packages/wayland.toml`, `tools/build-wayland.py` | linked |
| wayland-protocols (XML files) | 1.50 | MIT | fetched by `tools/build-wayland.py`, SHA-256 checked | at build time; the code generated from them is linked |
| libffi | 3.8.1 | MIT | `packages/libffi.toml`, `tools/build-libffi.py` | linked into libwayland |
| libxkbcommon | 1.13.2 | MIT, MIT-open-group, HPND, HPND-sell-variant, ISC and a Digital Equipment Corporation notice, by file; the parser it links is bison output, GPL-3.0-or-later WITH Bison-exception-2.2 | `packages/xkbcommon.toml`, `tools/build-xkbcommon.py` | linked |
| xkeyboard-config | 2.49 | MIT/X11 and HPND, by file (`COPYING`) | fetched by `tools/build-xkbcommon.py`, SHA-256 checked | at build time only; the compiled keymap `keymap-us.xkb` is the output |
| libdrm (`xf86drm.c`, `xf86drmHash.c`, `xf86drmRandom.c` and the headers `drm_fourcc.h`, `xf86drm.h`) | 2.4.133 | MIT | fetched by `tools/build-weston.py`, SHA-256 checked | linked (the function that names a format modifier) |
| `input-event-codes.h`, the header of the evdev interface (origin in `packages/weston.toml`) | commit `89aa8a94053fdd22ed716fdf424a2d10e70b3188` | BSD-2-Clause (the header of the file) | fetched by `tools/build-weston.py`, SHA-256 checked | the key codes are compiled into programs |
| pixman for POSIX programs (second build) | 0.46.4 | MIT | `tools/build-pixman.py --posix` | linked into weston |
| OpenWF headers `WF/*.h` | 1.0 | Khronos permission notice (MIT-style, in each header) | `ports/openwf/include/WF` | with the programs' sources |
| libc++, libc++abi, libunwind (LLVM) | 23.1.6 | Apache-2.0 WITH LLVM-exception OR MIT OR NCSA | `packages/libcxx.toml`, `tools/build-libcxx.py` | linked into C++ programs and Mesa |
| VK-GL-CTS (dEQP) and the sources it fetches | `opengl-es-cts-3.2.14.1` | Apache-2.0 and the licences listed in `tests/deqp/LICENSES.md` | `tools/build-deqp.py`, `target/deqp/NOTICES` | no: test images only |

The graphics code of this repository (the window library, libWFC, libWFD, the
EGL platform, the dEQP platform) is MIT; the services (`compositor`,
`virtio-gpu`) are GPL-3.0-or-later like the other services. A closed program
that links the MIT parts and Mesa may stay closed.

The names of Khronos standards appear as names of interfaces. The words
"conformant" and "compatible" need the adopters program of Khronos and are not
used; the documents say that the interfaces are implemented and give the number
of cases that pass (`docs/deqp.md`).
