# Packages

Every third-party program of the system is a package. A package has one
description file, `packages/<name>.toml`, and the shell image is built from
the list of these files. This is the build-time half of the packages of the
phone OS: the format and the data are in place, and installing into a
running system belongs to subproject 5.

## Format

A description holds strings and lists of strings, one `key = value` each
(the subset of TOML that Rust's xtask and Python's `tomllib` both read).
Unknown keys are refused.

| Key | Meaning |
| --- | --- |
| `name` | The package name; equals the file name. |
| `version` | The pinned version of the source. |
| `kind` | `base` for the packages every system holds, `optional` for the rest (spec 5, 3.3). The words `addon`, `game` and `net` of earlier descriptions are gone. |
| `image` | The probe images the package goes into: `shell` (the shell image and the images built on it), `games` (the games image besides), `net` (the images with the network service) or `fstack` (F-Stack, in the images with the network service and the image of its probe). |
| `release` | The number of the build of this version, a string of digits (`"1"`). |
| `summary` | One line of up to 80 ASCII characters without `"`: what the package is. |
| `url` | The https URL of the source archive, or of the one file that is the source (the root certificates of `ca-bundle`). |
| `sha256` | SHA-256 of the archive, 64 lowercase hex digits. |
| `license` | SPDX expression of the licence. It names what is linked in too: `tools/check-licenses.py` refuses a package whose expression lacks a licence of one of its `build_depends`. |
| `depends` | The packages it needs when it runs (nano, htop and ncdu need ncurses; doomgeneric needs freedoom). Only packages that have files; a base package depends on base packages only; an optional package never names a base package, the base is always there. |
| `build_depends` | The packages linked into it when it is built (nginx links openssl and pcre2; BusyBox links the ready-made utilities). Their notices go into its own. |
| `provides` | Other names the package answers to (`doom`): no package has that name and no other package gives it. |
| `needs` | What the device must offer: a subset of `display`, `input`, `net`. |
| `notices` | More notice files for `/usr/share/licenses/<name>/`: `"<file name> = target:<path from target/>"` or `"<file name> = tree:<path from the root of the tree>"` (F-Stack's acknowledgements). |
| `build` | The build script, from the workspace root. |
| `program` | The image program its build links, if it has one of its own. |
| `dirs` | Directories only this package needs. |
| `files` | `"<path in the image> = <source>"`, where the source is `elf:<program>`, `terminfo:<entry>`, `bytes:<name>` or `link:<name>`, a symbolic link to a file of its own directory (`/bin/cat = link:busybox`: `ls -l` shows `cat -> busybox`). Several paths may name one program (hard links), and the links to one name share one file of the image. A link must name a file of the image that is no link itself. The list may be empty for a package whose code another package links (musl-fts gives pax its `fts`); some package must then name it in `build_depends`. A link names a file of the package, of a package in its `depends` or of a base package. |
| `license_file` | Optional: the licence file in the source tree, for tools that read it; empty where the files of the source state their terms in their headers (paxmirabilis). |

Example (`packages/nano.toml`):

```toml
name = "nano"
version = "9.2"
kind = "optional"
image = "shell"
release = "1"
summary = "GNU nano text editor"
url = "https://ftp.gnu.org/gnu/nano/nano-9.2.tar.xz"
sha256 = "05ecb99247b782e8a5b3a25ed4101dd034b0236902f7449bc9795b717642f7e9"
license = "GPL-3.0-or-later"
depends = ["ncurses"]
build_depends = ["ncurses"]
build = "tools/build-nano.py"
program = "nano"
files = [
  "/bin/nano = elf:nano",
]
```

The description is the one place for the version, URL and SHA-256. The
scripts of `tools/` read them through `tools/pkgdesc.py`, and xtask reads
them for the licence notes of the image.

## What xtask does

- The shell image (`boot-ash-dialog.img`) holds the base set and the add-ons.
  Its files and its programs come from the descriptions. The probe images list
  the few files they use and hold no package, so they get no add-on.
- `cargo xtask packages` checks the descriptions: a missing SHA-256, licence,
  version, URL, release, summary or build script, a package without files that
  no package links in, a file that two packages claim, an unknown name in
  `depends`, `build_depends` or `provides`, a runtime dependency on a package
  without files, a dependency that breaks the rules of kinds and images, a
  link to a file of a stranger and a cycle in either list each stop it.
  It also checks that every file of the shell image belongs to exactly one
  package or to the base system (init and the services: `SYSTEM_PATHS` in
  `xtask/src/rootfs.rs`), and that every link names a file of its directory
  in the image. `/bin` holds the programs of the packages; the RAM service
  and the test program `login-probe` are in `/libexec`. `cargo xtask ci` runs this check first.
- `cargo xtask packages table` builds the image and prints a table with the
  name, version, licence, kind, number of files and bytes of each package.
  A program that several paths name counts once, for the first package that
  names it, so the packages linked into BusyBox (sbase, toybox, ncompress, chimerautils,
  nbase, paxmirabilis, util-linux) show 0 bytes (their names are links to `busybox`;
  so are the `tput` and `tabs` of ncurses). It then builds `boot-net.img` and
  prints its table, the network packages among the rows. `cargo xtask
  ash-dialog` prints the table of the shell image.
- The games image (`boot-doom.img`) holds the shell image's packages and the
  games: Doomgeneric (`/bin/doom`, GPL-2.0-or-later) and the Freedoom data
  (`/games/freedoom1.wad`, BSD-3-Clause). The shell image holds no game.
  `cargo xtask doom-headless [MACHINE]` builds the games image and plays the
  demo of Freedoom from ash without a screen (`doom -iwad /games/freedoom1.wad
  -timedemo demo1 -nodraw`). The image carries the licence texts and the notes
  of the sources (`DOOM-LICENSE`, `DOOM-SOURCE`, `FREEDOOM-LICENSE`,
  `FREEDOOM-SOURCE`), and the check of the image compares the WAD with the
  one the build script unpacked.
- pixman (`packages/pixman.toml`, MIT) is a base package that installs no file:
  the composition service links its AArch64 NEON and portable C paths statically
  (`tools/build-pixman.py` fetches the pinned archive, checks its SHA-256 and
  builds `target/pixman/libpixman.a` with the headers and the shim of
  `ports/pixman`; `lib/pixman` links it). Nothing but the service links it, so
  `xtask/src/packages.rs` names it in `SERVICE_LIBRARIES`, the one way a
  package without files and without a package that links it in is accepted. Its
  licence text is `COPYING` of the archive, and its notice directory
  `/usr/share/licenses/pixman/` carries it with the note of the source.
- The Wayland stack (plan G8v, `docs/wayland.md`) has four optional packages of the games image
  that install no file: libffi 3.8.1 (`packages/libffi.toml`, MIT), libwayland 1.26.0
  (`packages/wayland.toml`, MIT; it names libffi in `build_depends`), libxkbcommon 1.13.2
  (`packages/xkbcommon.toml`, MIT and the permissive licences of its files) and weston 16.0.2
  (`packages/weston.toml`, MIT and the BSD-2-Clause header of the key codes; it names wayland and
  xkbcommon). `tools/build-{libffi,wayland,xkbcommon,weston}.py` and `tools/build-pixman.py
  --posix` fetch the pinned archives (copies are kept in `target/<name>-src/`; a second archive for
  wayland-protocols, one for xkeyboard-config and one for libdrm come with the scripts that use
  them, each with its SHA-256) and build static libraries against the sysroot of relibc without
  meson (`cargo xtask weston`). `xtask/src/packages.rs` keeps the four out of every image (`BUILD_ONLY`) until
  a package with its programs exists. The notices of wayland carry the COPYING of wayland-protocols,
  those of xkbcommon the COPYING of xkeyboard-config (whose compiled keymap the package uses), and
  those of weston the licence texts of the libdrm files and of the header of the key codes.
  `python3 tools/test_build_{libffi,wayland,xkbcommon,weston}.py` compare the file lists with the
  meson.build files of the archives and check the patches and the configuration. The four are in
  `BUILD_ONLY` of `xtask/src/packages.rs`: built and checked in ci, listed in no image before series 0.8.
- libc++ (`packages/libcxx.toml`, Apache-2.0 WITH LLVM-exception OR MIT OR NCSA, 23.1.6) is an
  optional package of the games image that installs no file: C++ programs
  link it. `tools/build-libcxx.py` fetches the release archive of the LLVM
  project (a copy is kept in `target/libcxx-src/`), checks its SHA-256 and
  builds `target/libcxx/lib/{libc++,libc++abi,libunwind}.a` with the headers
  in `target/libcxx/include/c++/v1` (`docs/cxx.md`). `xtask/src/packages.rs`
  names it in `SERVICE_LIBRARIES`, as no package links it in yet; its licence
  text is the three `LICENSE.TXT` files of libcxx, libcxxabi and libunwind.
  `python3 tools/test_build_libcxx.py` checks the site configuration, the patch
  of libunwind and the names the libraries leave undefined.
- Mesa (`packages/mesa.toml`, 26.3.1: MIT with Apache-2.0, BSL-1.0, BSD-2-Clause,
  BSD-3-Clause, HPND-sell-variant and public-domain files) is an optional package of the games
  image that installs no file: programs that draw with EGL and OpenGL ES link it
  (`apps/gles-cube` is the first). `tools/build-mesa.py` fetches the release
  archive and libdrm 2.4.133 (copies are kept in `target/mesa-src/`), checks both
  SHA-256 digests, applies the patches of `ports/mesa/patches` and builds with
  meson and ninja one archive, `target/mesa/lib/libmesa.a`, of the softpipe driver,
  the EGL of Mesa and its OpenGL ES 2 and 3 API, with the headers of Khronos in
  `target/mesa/include`, against the sysroot of relibc and the libc++ of the
  package `libcxx` (`cargo xtask mesa`). The host needs meson 1.5 or newer, ninja,
  flex and bison (Homebrew's, as the macOS one is too old). The Python packages of the
  generators (Mako, MarkupSafe, PyYAML, packaging) always come from a venv in
  `target/mesa/venv`, installed with `--require-hashes --no-deps --only-binary :all:` from
  `tools/mesa-requirements.txt` (hashes of the PyPI wheels for macOS arm64 and Linux
  aarch64 and x86_64); a host meson older than 1.5 is replaced by the pinned one of
  `tools/mesa-requirements-meson.txt`. The digest of both files is in the stamp.
  `cargo xtask mesa-reference` (arm64 Linux only, `probe.yml` command `mesa-reference`)
  builds the same Mesa for Linux and compares the CRCs of the cube.
  `xtask/src/packages.rs` names it in `SERVICE_LIBRARIES` until a package with files links it in; its licence text is `target/mesa/NOTICES`
  (Mesa's licence, the texts of MIT, Apache-2.0 and BSL-1.0, and the licence
  heading of each file with other terms). `python3 tools/test_build_mesa.py`
  checks the options (dropping `opengl=false` is refused, and the options as meson
  configured them are compared again), the cross file, the patches (and that they apply
  to the cached archive), the static libraries of the build tree, the checks for names
  defined twice, shared with the C library or the C++ runtime, and left undefined.
- VK-GL-CTS (dEQP, Apache-2.0, tag `opengl-es-cts-3.2.14.1`) has no package record:
  its programs (`deqp-egl`, `deqp-gles2`, `deqp-gles3`, `deqp-gles31`) go into the test
  images only and never into a release. `tools/build-deqp.py` builds them against the
  archives of the packages `mesa` and `libcxx` (`docs/deqp.md`); the licences of the tree
  and of the sources it fetches are in `tests/deqp/LICENSES.md` and the texts of what is
  linked in `target/deqp/NOTICES` (`docs/graphics-licenses.md` lists every licence of the graphics stack). The package `libcxx` serves Mesa and dEQP as well as
  C++ programs, and the record of Mesa names it in `build_depends`.
- FreeType (`packages/freetype.toml`, FTL, 2.14.3) is an optional package of the
  image kind `games` that installs no file: the package `lvgl` links it and
  names it in `build_depends`, so the notices of `lvgl` carry its licence.
  `tools/build-freetype.py` fetches the pinned archive (a copy is kept in
  `target/freetype-src/`), checks its SHA-256 and builds
  `target/freetype/libfreetype.a` from eleven files of the source (the TrueType
  driver with its byte-code interpreter, the sfnt container and the smooth
  rasterizer) with the settings of `ports/freetype/{ftoption.h,ftmodule.h}`;
  the headers a program includes are in `target/freetype/include` with those two
  files in place, and `--host` builds the same files with the compiler of the
  host into `target/freetype-host/` (a guest rebuild leaves it alone). The settings keep the glyph path integer
  arithmetic on one thread (no assembler, no LCD filter, no variable fonts, no
  properties read from the environment), so the same sources and the same font
  file give the same pixels on every run. After the build the script stops when
  an object leaves undefined a name outside the exact list of the C library's
  functions the library calls (`fopen`, `fread`, `fseek`, `ftell`, `fclose`,
  `malloc`, `realloc`, `free`, `qsort`, `setjmp`, `longjmp`, `memcpy`,
  `memmove`, `memset`, `strcmp`, `strlen`, `strstr`, and the two names of the
  stack protector; `strtol`, `strtod`, `calloc`, `snprintf` and the like trip
  the check, as the property strings and the debug memory would), when relibc's
  `libc.a` does not define one of them, when the library reaches `getenv`,
  threads, the dynamic loader, `mmap` or a floating-point function of libm,
  when `getenv` is in an object, when an object calls `FT_Property_Set`
  from outside its own file, or when the text `FREETYPE_PROPERTIES` is in one.
  The flags include `-fwrapv` and, for `--host`, `-funsigned-char` (the `char` of
  AArch64 Linux). `python3 -I tools/test_build_freetype.py` checks the
  configuration file and these rules on samples; the header of that file records
  one real run of the planted fault (`STAFETO_FREETYPE_PORT_DIR` pointed at a
  copy of `ftoption.h` with the environment properties on), which the build
  refuses with `getenv`, `strtol` and the `FREETYPE_PROPERTIES` text. FTL asks a distribution to say in its documentation
  that the software is based in part on the work of the FreeType Team: the
  line is `ports/freetype/CREDIT.txt`, which the notices of a package that
  links FreeType carry in `/usr/share/licenses/<name>/freetype/`; the notes of a
  release that holds such a package quote it. FTL is not compatible with
  GPL-2.0-only, so a GPL-2.0-only program (BusyBox) must not link FreeType.
- LVGL (`packages/lvgl.toml`, MIT with the font under OFL-1.1 and FreeType under FTL linked in, 9.6.0) is an
  optional package of the image kind `games` that names FreeType in
  `build_depends`, so its notice directory carries FreeType's licence text and
  credit line in `/usr/share/licenses/lvgl/freetype/`. `tools/build-lvgl.py`
  fetches the release archive of the tag (111 MB, kept in `target/lvgl-src/`,
  SHA-256 checked), unpacks only `src`, `include`, `lvgl.h`, `lv_version.h` and
  `LICENCE.txt` into `target/lvgl/lvgl-9.6.0`, compiles every C file of `src`
  with `ports/lvgl/lv_conf.h` (one thread, integer drawing into XRGB8888, only
  the widgets of the demo, FreeType for text, no file system, no monitors, no
  drivers) but `src/osal/lv_linux.c` (the load figure of the system monitor,
  which reads `/proc/stat` through stdio), and archives `target/lvgl/liblvgl.a`.
  It runs `tools/build-freetype.py` first and compiles against its headers.
  The flags include `-funsigned-char` (the `char` of AArch64 Linux, on the host
  build too), `-fwrapv` and `-ffp-contract=off`; `--host` builds the same files
  with the compiler of the host into `target/lvgl-host/` (a guest rebuild leaves it alone). The font
  `LiberationSans-Regular.ttf` and its licence text come out of the archive into
  `target/lvgl/`. After the build the script stops when the compiler's macros
  differ from the settings that fix what is drawn (the defaults of LVGL
  included: a part that is on by default and should be off is found), when an
  object leaves undefined a name that is neither a function of
  `libfreetype.a` nor one of the exact list of the C library's functions the
  library calls (`abort`, `memcmp`, `memcpy`, `memmove`, `memset`, `strcat`,
  `strchr`, `strcmp`, `strcpy`, `strlen`, `strncat`, `strncmp`, `strncpy`,
  `strnlen` and the two names of the stack protector), when relibc's `libc.a`
  does not define one of those, when the library calls a thread, loader, mapper
  or floating-point function of libm, or when it calls `FT_Property_Set`,
  `FT_Set_Default_Properties`, `FT_Library_SetLcdFilter` or `getenv`.
  `python3 -I tools/test_build_lvgl.py` checks the configuration file and these
  rules on samples; its header records one real run of the planted fault
  (`LV_USE_OS` set to `LV_OS_PTHREAD`, through `STAFETO_LVGL_PORT_DIR`), which
  the build refuses with the `pthread_*` names. The package's program is
  `/bin/lvgl-demo` (`apps/lvgl-demo`: a Rust crate on `posix-crt` with its
  feature `window`, whose build script runs `tools/build-lvgl.py` and compiles
  `ports/lvgl/{main.c,stafeto_display.c,stafeto_input.c}` with the demo's
  files, then links them with `liblvgl.a`, `libfreetype.a` and relibc's
  `libc.a`; the program has no `DT_NEEDED` and a `PT_GNU_STACK` of 256 KiB), and
  the font is `/usr/share/fonts/LiberationSans-Regular.ttf`. The licences that
  meet in the linked program: the demo's own files (`ports/lvgl`, `tools/lvgl-ref`
  and the crate `apps/lvgl-demo`) and LVGL are MIT, FreeType is under the
  FreeType Licence (its credit line travels in the notices), relibc is MIT, and
  the POSIX layer (`posix-abi`, `posix-crt`) is GPL-3.0-or-later with the GCC
  Runtime Library Exception 3.1, which lets a program of any licence link it
  (`comp-client` is MIT). The font is a data file under the SIL Open Font
  License 1.1 that no program links, and its licence text is in the notices of
  the package.
  The sources are built with `-fmacro-prefix-map`, the scripts refuse an object
  that holds the build directory's path, and so does the build of the program
  (its C objects and the final ELF). The archive of the
  tag is pinned by its SHA-256; if GitHub ever changes its bytes, the fallback
  is to pin the commit of the tag (`80ca777e37a2b176770726a02e07a6fb79ef0b39`)
  and fetch only `src` and `include` of it with a sparse shallow checkout, as
  `tools/build-relibc.py` fetches relibc.
- The demo screen of LVGL (`ports/lvgl/{demo.c,demo.h,scene.h,schedule.c,schedule.h,keys.c,keys.h,crc.c,crc.h}`)
  is plain C over a small contract that `demo.h` states: two XRGB8888 buffers of
  640 x 400 that the host program supplies, a post of a finished frame with the
  rectangles that changed, a wait for a free buffer, events handed in, the time
  and a log line. `scene.h` holds the places of the widgets and the 22 events of
  the scenario (16 of them changes). In probe mode the clock is virtual (16 ms a
  turn) and `schedule.c` hands LVGL one input change at a time, the next only
  after the frame has settled (no frame drawn, no animation running, one more
  read of the same device), so the CRC of a frame does not depend on when the
  events arrived. `tools/build-lvgl.py --host` also builds the reference program
  `target/lvgl-host/lvgl-ref` (`tools/lvgl-ref/main.c`): the same demo, LVGL and
  FreeType code on the host, which prints the CRC-32 of the first settled frame
  and of the frame after the scenario, the state line (`presses 2 option 1
  switch 1 slider 75 text hi`), and with `--evidence` the determinism evidence of
  the glyph path (the hinted outline and the bitmap of `a g W 0` at 16 pixels,
  the multiple-masters flag, the kerning of `AV`, the interpreter version).
  `python3 -I tools/test_lvgl_port.py` tests the CRC, the key table and the
  schedule, shows planted faults failing, and runs the reference with every way
  of feeding the events against the pinned CRCs, turns, frames, pool use and
  evidence lines. The reference opens the font under a relative path as long as
  the guest's (LVGL keeps the path in its pool), so the pool's largest use is
  the same on both. `docs/lvgl.md` tells the whole of it, with the probe.
- F-Stack (`packages/f-stack.toml`, the TCP/IP stack of FreeBSD 15 in user
  space, BSD-2-Clause and BSD-3-Clause with files under BSD-4-Clause,
  RSA-MD, Beerware, MIT-CMU, ISC and MIT) is an optional package of the image kind `fstack` that installs only its
  settings, `/etc/fstack.ini`. `tools/build-fstack.py` builds its library
  `libfstack.a` from the pinned commit with `ports/f-stack` (the patch and
  the host layer of stafeto, which replaces DPDK) and joins it with the probe
  of `tests/fstack-probe`; `cargo xtask fstack-probe` runs the stack on its
  own loopback in the image `boot-fstack-probe.img`, and `cargo xtask
  fstack-probe device` runs it on the second network device the program
  claims (`libvirtio_net.a`, the images `boot-fstack-device.img` and its
  variants with the shell and the network service); the images carry
  F-Stack's licence and the acknowledgements its four-clause files and its
  MD5 ask for (`FSTACK-LICENSE`, `FSTACK-SOURCE`). The installed headers are
  those of the build without thread-local storage: `ff_api.h` declares
  `pcurthread` a plain variable.
- nginx on the stack (`packages/nginx-fast.toml`, an optional package of the image kind
  `fstack`, BSD-2-Clause) links the object of the package `nginx` with
  `libfstack.a`, the device's driver and the glue of `ports/f-stack` into
  `/bin/nginx-fast` (`tools/build-libc-so.py programs`; `-z nostart-stop-gc`
  keeps the sets of the stack, `-z stack-size=1048576` gives it a main stack
  of 1 MiB) and installs `/etc/nginx/nginx-fast.conf`. It needs the network
  and the second device, so only the images with both devices hold it
  (`boot-fast-nginx.img` and its variants, `Package::needs_network_device`).
  Its `build_depends` are f-stack, openssl and pcre2, so its notice directory
  holds F-Stack's (`/usr/share/licenses/nginx-fast/f-stack/`, with the file
  `NOTICES` of the copyright lines and terms of the files the stack's build
  compiled, which `tools/build-fstack.py` writes). F-Stack's notices are in
  these two packages in the distribution: the kernel archive, the base archive and `boot-base.img`
  carry none of them, the full archive and `boot-full.img` carry them only in these two packages,
  and the full image built without F-Stack holds none (`cargo xtask dist-licenses` checks it).
  The probe images that hold the stack (`fstack-probe`, `fast-layer`,
  `nginx-fast`) carry the same notices at the level of the image, in
  `FSTACK-LICENSE`.
  `cargo xtask fast-probe nginx` runs the pages over HTTP and HTTPS, a reload
  under load, a worker killed, the quit and the worker under nobody; with
  `crash` the network service ends under requests; with `steps` the service
  counts its steps; `cargo xtask net-vz --fast --static1 --nginx` runs it on
  Apple VZ with `wrk`.
  **Memory of a worker.** A worker pays for its connections from its quota. In the image of EC2
  the workers of `/bin/nginx-fast` get 192 MiB by a grant of the process service
  (`fstack::AWS_GRANTS`), which hold 1 000 connections with an answer of 64 KiB each, also over
  TLS. The grant has two places: the image ships one worker, and the second place is for the new
  worker of a reload (`kill -HUP`) while the old one ends. Keep twice as many places as workers:
  with `worker_processes 2` both places are taken, and the new workers of a reload get the quota
  of a command until the next start. A `t4g.small` (2 GiB) holds no more than two places of
  192 MiB. In every other image the worker keeps the 32 MiB of a command, which hold about 200
  answers of 64 KiB at once, about 580 TLS connections or about 180 HTTP/2 connections with an
  unread answer of 64 KiB. At the limit nginx logs the failed allocation, drops that connection
  and serves the others.
- The images with the network service (`boot-net.img` of `cargo xtask net`,
  the images of the network probes) hold the shell image's packages and the
  network packages: OpenSSL 3.5.10 (`/bin/openssl`, Apache-2.0), curl 8.24.0
  (`/bin/curl`, curl) and `ca-bundle`, the root certificates of Mozilla
  (`/etc/ssl/certs/ca-certificates.crt`, MPL-2.0). OpenSSL is built into the
  static archives `libcrypto.a` and `libssl.a`, which curl and `openssl` link
  (the loader opens no library beside libc.so). The source of `ca-bundle` is
  one PEM file put in the image unchanged; the release takes its notice from
  the header of the file and the text of MPL-2.0 from
  `tools/ca-bundle/MPL-2.0.txt`. The images carry the licences and the notes
  of the sources (`OPENSSL-LICENSE`, `OPENSSL-SOURCE`, `CURL-LICENSE`,
  `CURL-SOURCE`, `CA-BUNDLE-LICENSE`, `CA-BUNDLE-SOURCE`). The images of the
  probe of TLS (`cargo xtask net-tls`) replace the bytes of the CA file with
  the same roots plus the probe CA of `cargo xtask probe-ca`.
  `cargo xtask net-tls chains` additionally needs Python 3.9+, OpenSSL,
  `nghttpd` and `h2load` on the host. Guest curl checks one and two
  intermediates, a cross-signed CA, a reordered chain and over 16 KiB
  of DER, with RSA and EC certificates selected by SNI. An expired
  intermediate and a wrong name must each give exit 60 and their own
  diagnostic. Guest curl lacks HTTP/2 support. Guest `openssl s_client`
  verifies the name and negotiates `h2`; host `h2load` drives 100 streams
  on one connection with 65,535-byte initial windows. The listeners bind
  to loopback and the temporary certificates leave with the fixture.
  Set `STAFETO_TLS_BREAK` to `two`, `cross`, `long` or `reordered` to
  omit an issuer, `expired` or `wrong` to make a rejection case valid,
  `sni` to pin the first certificate or `alpn` to select the HTTP/1.1
  server. Each run must fail at the corresponding check. Separately,
  `cargo xtask nginx-probe` checks the first page after clients close
  before TLS. `STAFETO_TLS_BREAK=paused` keeps the workers stopped
  through that request to check the failure path.
- OpenSSH 10.6p2 `sftp-server` (`/usr/libexec/sftp-server`, BSD licences and freer ones: the
  whole `LICENCE` file is the package's licence) is the SFTP server `sftp` and `scp` talk to, an
  optional network package built by `tools/build-sftp-server.py`: that one program of OpenSSH,
  configured without OpenSSL and zlib, which the SSH server runs for each transfer.
- Dropbear 2026.95 (`/bin/dropbear`, MIT with parts under BSD-2-Clause and others: its whole
  `LICENSE` file is the package's licence) is the SSH server, an optional network package built
  by `tools/build-dropbear.py`: the server alone with its bundled LibTomCrypt and LibTomMath,
  no zlib, no PAM, no utmp, wtmp, lastlog or syslog, and the options of
  `tools/dropbear/localoptions.h`: no re-execution of the server for a connection, the SFTP server of the package `sftp-server`,
  no agent or X11 forwarding, no password login and no port forwarding of any kind (compiled
  out), and the limits of connections that have not authenticated (4 in all, 2 for an address, 30
  seconds, 3 tries), because each is a forked child and `fork` copies the whole address space.
  One change of the project stands over the release archive, `tools/dropbear/session-start.patch`,
  applied by the build: the server ends an authenticated connection that has started no shell,
  command or subsystem 60 s after its login (`SESSION_START_TIMEOUT`), so such a connection frees
  its memory; an opened channel with no request counts for nothing. With `-K 60` the server also
  ends a client that left three questions in a row without an answer, 180 s after it fell silent.
  Two ordinary cases change with this. A shared connection opened by `ssh -MNf` and not used within
  60 s is closed (one opened by a first session stays), and a laptop that sleeps for more than 3
  minutes loses its session because of `-K 60`.
  The server and `dropbearkey` are one program (`/bin/dropbearkey` is a link to `/bin/dropbear`).
  The description makes the empty directory `/etc/dropbear`. The boot script of the image
  (`/etc/rc` runs `/etc/rc.d/dropbear` after `ec2-key`, tools/rc), when
  the account `user` has an `authorized_keys` in the home `/etc/passwd` names, makes an Ed25519 host key with `dropbearkey`, prints
  `ssh: host key SHA256:...` on the console and starts `dropbear -F -s -j -k -w -K 60 -r KEY` (`-s -j -k`
  repeat what the build leaves out; `-w` refuses a login as root, which is reached from `user` with `doas`).
  `ec2-key` puts the key of the instance's key pair there, and only there: the home is `/data/home/user` when a data volume
  is attached (the service `datakey` makes it) and `/home/user` in memory otherwise (the script makes it empty and says so
  on the console); it refuses an account with an identifier under 1000, a home that is not an absolute path, and a home or
  `.ssh` that is a symbolic link, and writes the key through a temporary file made with `set -C` that has its owner and mode
  before it moves into place. To log in: `ssh -i KEY user@ADDRESS` (on QEMU, `ssh -i KEY -p PORT user@127.0.0.1` through the
  forward), then `doas -s` for a root shell or `doas COMMAND` for one command. `scp -i KEY file user@ADDRESS:` and `sftp -i KEY user@ADDRESS` copy files: the server runs `/usr/libexec/sftp-server` for them. `scp -O`, the protocol `scp` used before OpenSSH 9, asks for an `scp` program on the machine, and the image has none. `doas pkg update` works over SSH: the loader verifies the package session of a set-user-ID program with the root of the package service (below), so a root `pkg` started through `doas` or `su` has a genuine session. A start that offers a channel of the caller's own gets a new session of the service, and the program never sends the forged channel a request. The server is started again a second after it ends, and a line
  it prints is shown once until it changes. The build has no syslog, so the log goes to the
  standard error, and `-E` is not an option of it. `cargo xtask net-ssh` runs it on
  `boot-ssh-probe.img`: logins with a key made by the host's `ssh-keygen`, a refused key, refused
  passwords of 257 and 1 024 bytes, the options of the server shown at work (the public key alone
  offered, both kinds of port forwarding refused; `/proc/<pid>/cmdline` holds the name of a program
  alone, so the script prints the command line it starts), the fingerprint on the console,
  connections held before authentication with an HTTP request and a login still answered after
  them, and the pseudo terminals.
- Privilege and accounts. Three programs of the shell image carry the set-user-ID bit of root (mode 4755): `/bin/su` and
  `/bin/passwd`, which are one program, `busybox-suid` (the package of that name: BusyBox 1.37 built a third time from the
  same archive by `tools/build-busybox.py`, with the applets `su` and `passwd` alone, BusyBox's own set-user-ID support on,
  no table of applets and so no `/etc/busybox.conf`, and the C main of `tools/busybox/suid-main.c`, which has none of the
  console branches of the main of the shell's program), and `/bin/doas` (OpenDoas 6.8.2, ISC, `tools/build-doas.py`: no PAM,
  no shadow authentication and no timestamps, so a rule with a password is refused and the program reads no password). The
  shell's `/bin/busybox` is 0755 and has no bit: a bit on it would reach all its applets through their links, and its main
  starts the console session for the name `ash-getty`, which no user may reach with the rights of root. The package file format
  refuses a set-ID mode, so the three files are system files of the image (`xtask/src/rootfs.rs`, in `SYSTEM_PATHS`) that
  name the programs the packages `busybox-suid` and `doas` build, and the host tests of `rootfs.rs` fail when any other file
  of the shell image has the bit. The file `/etc/doas.conf` (mode 0400, root) holds one rule, `permit nopass
  :wheel` with no `keepenv` and no `persist`: the members of the group `wheel` (gid 10, `wheel:x:10:user` in `/etc/group`)
  run any command as any user without a password, and everyone else is refused with `Operation not permitted`.
  `su` reads a password (the hash of the target in `/etc/shadow`; root's field is `!` in the shipped image, so `su root`
  works after `passwd root` as root) and does not check `/etc/shells` (relibc has no `getusershell`). The hashes are
  BusyBox's own (`USE_BB_CRYPT`, MD5 and SHA-256 or SHA-512, default SHA-512 with the 5000 rounds of the default, so no
  `rounds=` in the field), never libc's DES `crypt`. The shell's BusyBox also has `adduser`, `addgroup`, `deluser`,
  `delgroup` and `chpasswd` (the applets root runs; identifiers 100 to 999 for system accounts and 1000 to 60000 for the
  others). `cargo xtask users` runs the probe: the modes above, `doas` for a member and a non-member of `wheel`, and `su` and
  `passwd` with the identifiers they keep.
- nginx 1.30.9 (`/bin/nginx`, BSD-2-Clause, with `/etc/nginx/mime.types` and
  `/etc/nginx/nginx.conf`) and PCRE2 10.50 (BSD-3-Clause with the PCRE2
  exception, linked into nginx, no file of its own) are network packages
  too. An image with nginx carries `NGINX-LICENSE`, `NGINX-SOURCE`,
  `PCRE2-LICENCE` and `PCRE2-SOURCE`. nginx's `configure` runs its probes for
  the target through `tools/nginx/cross-autotest.patch` and
  `tools/nginx/autotest-answer.py`, which answers sizes from the compiler and
  every other run-probe from a table with a reason; a probe it does not know
  stops the build. nginx has the modules of TLS and HTTP/2
  (`--with-http_ssl_module --with-http_v2_module`) and links OpenSSL's static
  archives (`depends` names `openssl`); `nginx -V` lists both modules. The
  package's `nginx.conf` serves HTTP on port 80 alone: a server of TLS needs
  a key and a certificate, which no image of a release carries.
  `tools/nginx/tls.conf` is such a server (port 443, `http2 on`,
  `ssl_protocols TLSv1.3`); it goes, with nginx's key and certificate from
  the probe CA, only into the images of `cargo xtask nginx-probe`
  (`boot-nginx-probe.img` and `boot-nginx-probe-steps.img`), whose settings
  include it. It speaks TLS 1.3 alone, with OpenSSL's default suites of TLS
  1.3; settings that add TLS 1.2 get nginx's default `ssl_ciphers`
  (`HIGH:!aNULL:!MD5`), which still holds the exchange of keys by RSA and
  the CBC mode, and should name `ssl_ciphers`.
- The build scripts of the packages run in build order: the base first, each
  package after the packages it links in (`build_depends`). The build groups
  follow from `kind` and `image`: base and shell, optional and shell,
  F-Stack, games, network.

## Package files and keys

The library `lib/pkgfmt` reads and writes the package file `.stpkg` and what
surrounds it. Reading needs no allocator, so a program on the device can use
it; the writers and the checks that hash whole packages are behind the
feature `write`.

### The package file

A container with the layout of the boot image (a 16-byte header, a table of
48-byte entries, files at 4 KiB boundaries, zeros to the end of the last
page), signature `STAFPKG1`, version 1, read by
`bootimg::BootImage::parse_as(bytes, &pkgfmt::PACKAGE)`. Then one trailer page.

| Part | Content |
|---|---|
| file 0 `meta` | text, at most 4 KiB: the keys `name version release arch series license depends provides needs summary url sha256 recipe commit relibc size`, one `key value` line each, in this order; a list with no members is `-` |
| file 1 `rootfs` | a `STAFROOT` version 2 table; its file numbers are the numbers of the container's files |
| file 2 `manifest` | one line per entry of `rootfs`, in its order: `<sha256 or -> <size> <mode, 6 octal digits> <elf or -> <path>` |
| files 3.. | the contents, each named by its number in decimal digits |
| trailer | 4 096 bytes: the signature block (456 bytes) and zeros |

`Package::parse` checks, each rule with its own error: whole pages and a
trailer that covers everything before it; the file names above; no page after
the last file; at most 1 024 entries; every content file referenced by an
entry; owner 0:0 and no set-ID, set-GID or sticky bit; `meta` and `manifest`
in their strict form, the manifest agreeing with the table in path, mode, size
and the `elf` mark; `size` in `meta` equal to the length of the content files.
`Package::check_policy(name)` adds the rules of official packages: the files
`/usr/share/licenses/<name>/LICENSE` and `SOURCE` exist and nothing else lies
under `/usr/share/licenses/` outside that directory. `Manifest::check`
(feature `write`) hashes every file and compares.

### Signatures

One block, `STAFSIG1`, signs three kinds of data: a package (kind 1), an index
(2) and a revocation list (3).

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `STAFSIG1` |
| 8 | 4 | version = 1 |
| 12 | 4 | kind |
| 16 | 8 | `covered`: the length of the signed bytes |
| 24 | 32 | SHA-256 of the signed bytes |
| 56 | 8 | time of signing, seconds UTC |
| 64 | 64 | key name: a length byte, 1 to 63 bytes of `[a-z0-9-]`, zeros |
| 128 | 64 | Ed25519 signature |
| 192 | 4 | length of the certificate: 0 or 256 |
| 196 | 4 | zeros |
| 200 | 256 | the certificate or zeros |

The signature covers `stafeto signature v1` and a zero byte, then bytes 8 to
128 of the block. The kind, the length, the hash, the time and the key name are
therefore all signed, and the signature of an index cannot serve as one of a
package. `INDEX.sig` is a block of kind 2 over `INDEX`; `revoked.sig` is a
block of kind 3 signed by a root directly.

The certificate `STAFCRT1` (256 bytes) lets a root vouch for a release key:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | `STAFCRT1` |
| 8 | 4 | version = 1 |
| 12 | 4 | purposes: bit 0 `packages`, bit 1 `elf` |
| 16 | 64 | key name |
| 80 | 32 | public key |
| 112 | 8 | start of the term, seconds UTC |
| 120 | 8 | end of the term |
| 128 | 64 | name of the issuing root |
| 192 | 64 | the root's signature over `stafeto certificate v1`, a zero byte and bytes 0 to 192 |

`trust::verify(block, kind, digest, covered, trust, revoked)` checks in this
order: kind (`WrongKind`), length (`LengthMismatch`), hash (`BadHash`). Without
a certificate the key must be in `trust.roots` (revocation lists) or
`trust.direct` (packages and indexes of a repository the owner added);
otherwise `UnknownKey`. With a certificate (kinds 1 and 2) its issuer must be
in `roots` with a valid signature and the block's key name (`BadCertificate`),
the `packages` purpose must be set (`WrongPurpose`) and the time of signing
must lie in the term (`OutsideCertificate`). A key named in the revocation
list is refused (`Revoked`) when the block was signed at or after the entry's
time; the clock of the device takes no part. Last the Ed25519 signature is
checked (`BadSignature`). The official repository trusts the roots of
`keys/*.pub` (`pkgfmt::OFFICIAL_ROOTS`) and no direct key.

### Index and revocation list

`INDEX` is a header (`format 1`, `repository`, `series`, `arch`, `serial`,
`expires`), an empty line, then entries separated by one empty line, names
ascending. The fields of an entry come in the order `name version [provides]
[depends] [needs] license size sha256 recipe file [source] summary`; optional
lines (below) may follow any line of the header or of an entry. `revoked`
is `format 1`, `serial N` and zero or more `revoke <key name> <time>` lines,
names ascending. Times are `YYYY-MM-DDThh:mm:ssZ`. Both parsers are strict and
name the line of a mistake (`BadIndex(n)`, `BadRevoked(n)`); the writers read
their own output back.

### Optional fields

A later change may add a field to `meta`, to the header of `INDEX` or to an
entry, within a series whose systems are already installed. It is written as an
optional line:

```text
?key value
```

- `key` is 1 to 32 bytes of `[a-z0-9-]`; `value` is not empty and follows the
  rules of every line (no space at the end, no control character, within the
  limit of the line and of the file).
- It stands after any line of its block (`meta`, the header, one entry), never
  as the first. A writer puts the optional lines at the end of the block, their
  keys ascending.
- A reader that does not know the key skips the line. A reader that knows it
  checks the value, and a bad value is an error.
- A key stands once in a block, and a block has at most 16 such lines.
- Each field has one spelling: a field that is written without the mark is
  refused with it (`?size 1`), and a field added as optional keeps the mark for
  good.
- A line without the mark whose field the reader does not know is refused, and
  the message names the field.

Only a field whose loss leaves an old reader correct and no less safe may be
optional. Rights, needs, conflicts, the minimum version of the system,
revocation, hashes and sizes are written without the mark, so that an old reader
refuses them. The members of the lists of values (`needs`, the names of
`depends` and `provides`) stay as they are: a member a reader does not know is
refused. `manifest` and `revoked` take no optional line.

The mark is a part of the signed text: a package's signature covers `meta`, and
the signature of an index covers all of it. `repo resign` copies the records as
they are. `repo` writes an index from the fields its tree knows, so a published
index with an optional line stops the carry and names the key; whoever adds a
field adds it to the writer of the tree together with the reader.

The `series` of an index is the `major.minor` of the system it serves, and a system accepts
the index of its own series only. A series is signed every week while it is supported: the
newest series, and each older one for 30 days after its successor opened (docs/release.md,
"Support of series"). The list of revocations goes to every series on the pages, and `publish`
refuses the packages of a series that left.

### Keys

A public key is one line, `ed25519 <base64 of 32 bytes> <name>`, in a file
`<name>.pub`; `keys/stafeto-root-1.pub` is the official root. A private key is
an unencrypted PKCS#8 version 1 Ed25519 key in PEM, in `<name>.key` with mode
0600 (the shape `openssl genpkey -algorithm ed25519` writes). A certificate is
the 256 bytes above in `<name>.cert`.

| Command | What |
|---|---|
| `cargo xtask keys root <name> [--dir D]` | a new root key pair, the name `...-root` or `...-root-N`; the private file is created with mode 0600 and never overwritten; only the public line is printed; `D` defaults to `$HOME/.stafeto-keys` |
| `cargo xtask keys release <name> [--dir D]` | the same for a release key, `...-release` or `...-release-YYYY` |
| `cargo xtask keys certify --root R.key --key K.pub [--purpose packages[,elf]] [--from YYYY-MM-DD] [--days N] [--out F]` | the certificate of `K` by the root `R`: purpose `packages`, start today at 00:00 UTC, 396 days, next to `K.pub` by default; the root must match `keys/<root name>.pub` when that file exists |
| `cargo xtask keys revoke --root R.key --init [--out D]` | the first list of revocations: `serial 1`, no entry, signed by the root (a block of kind 3 without a certificate); refused when `D/revoked` is there |
| `cargo xtask keys revoke --root R.key --key NAME --since T\|start [--list F] [--out D]` | adds a release key to the list `F` (`keys/revoked` by default) and signs it again with the serial one higher; `T` is `YYYY-MM-DDThh:mm:ssZ`, `start` is the start of the term of `keys/NAME.cert` (the time of the leak is unknown, every signature of the key falls); the list is read and its signature checked against the root first; a name twice, a root and a key of another root are refused |
| `cargo xtask keys show <file>` | what a `.pub`, `.cert`, `.sig` or `.stpkg` file says; it never opens a `.key` file |

A private key is never written into the working tree outside `target/keys/`
(the directory of development keys): `--dir` inside the tree elsewhere is
refused.

A certificate names its purpose (`packages`, `elf`) and its term. The key to
sign a release with is chosen by the tree: the certificate of `keys/*.cert`
with the purpose `packages` whose term covers the present time and starts
last (`keys::current_release_certificate`); `--key` without `--cert` takes
that certificate when it vouches for the very key given. The roots of the
official repository are `pkgfmt::OFFICIAL_ROOTS` (`keys::official_roots`),
the roots baked into `pkg` and `pkgd`; a file that merely lies in `keys/` is
trusted by nothing, and a test of `xtask` fails when the `.pub` files of
`keys/` differ from that list. A new root enters by a change of the list, and
after the first publication the root changes only with a new base. A
certificate is accepted through the file `keys/<issuer>.pub`, and
`repo --check --official` verifies with the roots and the list `keys/revoked`.

### Notices in the package

Every package carries `/usr/share/licenses/<name>/`: `LICENSE` (the licence
text from the outputs of its build, `xtask/src/notices.rs`), `SOURCE` (name,
version, licence, source URL and SHA-256, the script and the commit that built
it, the recipe, the files of `changes` of the package and of what is linked into it, the packages linked into it with their versions and licences,
the pin of relibc for a package with programs, and the source archive when it
has one), the files of `notices`, and for each package in `build_depends` a
directory of that name with its `LICENSE` and notices. No path under
`/usr/share/licenses/` belongs to another package's name. The notice files of
the images (`BUSYBOX-LICENSE` and the others) take their licence text from the
same function and are the same bytes as before.

### The recipe

`meta` and the index carry `recipe`, the SHA-256 of the sorted lines
`file <path> <sha256>` (the description of the package and of those built by
the same script; the script, the `tools/*.py` files it names, the files under
`tools/<base>/` for every loaded `tools/build-<base>.py` and under
`ports/<name>/`), `data <path> <sha256>` (every file of the package that is
no program), `tool clang <version>`, `pin relibc <commit>` and the scripts that
link programs (for a package with programs) and `build-depends <name>
<recipe>` for each package linked in. `cargo xtask pkg-build --recipe
<name>` prints the lines.

### Building packages

- `cargo xtask pkg-build [name...] [--key K.key --cert K.cert] [--time SECONDS]
  [--out D] [--recipe]` builds what the packages need and writes
  `target/pkg/<name>-<version>-<release>.stpkg` (the version is cut to its
  first eight digits when it is a commit). The programs are the stripped ELF
  files the images hold, so the bytes are the same. The table `rootfs` has the
  time `SOURCE_DATE_EPOCH` or the time of the commit, so a package builds
  again to the same bytes. A package is read back by the code that reads it
  on the device and passes the policy before it is moved to its place. The
  development keys of `target/keys/` sign (`keys.rs`); the signature block
  holds the certificate of `stafeto-dev-release` from `stafeto-dev-root`.
- `cargo xtask repo [--repository NAME] [--serial N] [--expires-days D] [--no-sources]
  [--key K.key --cert K.cert] [--dir D] [--check]` builds all packages and lays out
  `target/repo/<series>/aarch64/` (or `D`, which must be new, empty or under `target/`: `repo` deletes only what it made there): the packages, `INDEX` and `INDEX.sig`,
  `revoked` and `revoked.sig` (an empty list signed by the development
  root) and `src/`. An index lives 30 days at most. A package whose licence,
  or the licence of a package linked into it, is a GPL licence gets
  `src/<name>-<version>-<release>-src.tar.xz`
  (`tools/pkg-source.py`): the source archives of the package and of what is
  linked into it as their SHA-256 sums pin them, the files of the tree that the
  recipe names, and a README. `--check` verifies a directory: the signatures,
  the size and SHA-256 and `meta` of every package, the policy, the sources.
  The signed `repository` header defaults to `stafeto`. See [Publishing a third-party store](#publishing-a-third-party-store).
- `cargo xtask pkg-build --previous INDEX` and `cargo xtask repo --previous
  INDEX` carry packages from a published index (`INDEX` is the directory or
  the `https://` address of `<series>/aarch64`, `carry.rs`). The list of
  revocations and the index are verified with the roots of `keys/`
  (and the development root for a directory). A package whose `recipe` equals
  the entry of the index keeps its file byte for byte, its signature and the
  `file` of the entry (a full address; a relative name stays as it is when the
  index came from a directory), after the size, the SHA-256, the `meta` and
  the signature were checked against the present list (the one next to the
  index and the entries of `keys/revoked` of the tree; the list next to the
  index may not be older than the tree's, an index that has expired is
  refused, and so is one older than the serial in
  `packages/published-serial.txt`, lines `<series> <serial>`). A package of
  the same version whose recipe differs is carried all the same when what it
  installs equals what the file of the entry installs: the same `manifest`
  lines except the one of `SOURCE`, and the same `meta` fields except
  `recipe`, `commit`, `release` and `size` (a package built for one image
  with `replace` or `remove` is never compared). The plan prints `carried,
  same content` for it, and `built (content changed: first difference <path
  or meta field>)` for a package that differs. A package of a new
  recipe takes `release` one above the entry of the same version, or 1 for a
  new version or a new name; the `release` field of a description is a base
  the plan replaces. No index (answer 404, no `INDEX` file) means every
  package is new, unless `packages/abi.txt` says the series is frozen, which
  is a failure of the place the index is served from; any other failure stops the build, and so does a damaged
  file. A package signed by a revoked key is built again, which is how a
  revocation without a known time ends in a rebuild. `repo` takes the serial of
  the index plus one unless `--serial` is given. The carried files are copied
  into the repository directory and listed in `carried.txt` (a name, the
  address and the address of the source archive, separated by tabs; every
  address is checked to be a location an index can hold). The downloads use
  `curl -q` with https for every redirection and TLS 1.2 and above, as the
  tool on the device does.
- `cargo xtask release-build --packages-only (--tag TAG | --trial) --previous INDEX`
  runs this carrying for a packages-only update of a published series
  (docs/release.md, "Packages-only updates"): every package of the series is
  carried or built by its `recipe`, with no image, kernel or stage, and the build
  refuses a base package, a new package, a package that leaves, a lower version and
  a carried package linked with another relibc than the tree pins.
- `cargo xtask repo --from DIR [--storage]` writes `INDEX`, `INDEX.sig`,
  `revoked` and `revoked.sig` next to the package files of `DIR`, from their
  `meta`, without a build; with `--storage` the new files and their source
  archives get the address `<host>/<series>/aarch64/<file>` on the package host
  (`pkg::official_address()`, next to the index), and a carried file whose
  address is in a storage release of `stafeto/packages` on GitHub
  (`.../download/v<X.Y.Z>-aarch64/<file>`) moves to `<host>/<X.Y>/aarch64/<file>`;
  a carried address on the host stays, and any other address is refused; `--serial` is required, or `--serial-after ADDRESS` takes the serial of
  the index published at `ADDRESS` plus one after the roots accepted its signature (1 when there is none). `repo --check --official` verifies with the roots
  of `keys/` and `--official` takes `keys/revoked` and `keys/revoked.sig`
  as the list. `repo --check --official --remote ADDRESS` fetches the index, the list and every
  package file of the repository at `ADDRESS` (the pages of a published series) and checks them as a
  directory is checked, except for the source archives; `--check --with-official` trusts the
  development root and the official roots (the dry run of an update, whose carried
  packages carry the release key and whose new packages the development key).
- `cargo xtask repo resign --index F --anchor COPY --serial N --out D [--sig F.sig] [--expires-days D]
  [--key K.key --cert K.cert] [--root R.pub] [--min-certificate-days N] [--strict]` signs a published index
  again: the roots of `keys/` (or the root of a probe) accept the signature of the index and of `COPY`, the
  signed index in the release of the series, whose records the index must have byte for byte (the
  time of a key revoked since does not matter there, an index laid into the pages is not signed);
  the list judges the key that signs the new one, and with `--strict` the signatures of the index and of `COPY` too (the path that publishes a release); the serial may not go back; the certificate of the
  signing key has to last `--min-certificate-days` more; only `serial` and `expires` change and the
  records stay byte for byte (the new text is parsed again and its entries compared). The weekly job
  and the publication of a release run it through `tools/pages.py`.
- `cargo xtask release-build [--previous INDEX] [--no-abi]` is the first half of a release
  (docs/release.md): the check of the ABI fingerprint (with `--release` for a version without a
  suffix), the repository of `target/stafeto-release/pkg` with the carried and the built packages and their
  source archives, `boot-base.img`, `boot-full.img`, the kernel and the stage of `tools/dist.py`. It
  refuses a build that sets `STAFETO_PKG_ROOTS`. `cargo xtask release-pack` is the second half after
  the signing; `cargo xtask dist` runs both with the development key.
- `cargo xtask image full --without PACKAGE` builds the full image without an optional package and
  the packages that depend on it, as `target/boot-full-without-PACKAGE.img`. It runs on 1024M like
  the full image.
- `cargo xtask pkg-sign [--key K.key --cert K.cert] --dir D [--time T]` signs
  again with the release key the packages of `D` that the development key
  signed: only the last page changes, the length and the covered bytes are
  checked, and the new signature is verified against `keys/revoked`. The
  time of the new signature is the clock of the machine that signs (`--time`
  is for the probes): the time decides which revocations reach a signature,
  so the trailer the build wrote is not trusted for it, and a trailer from
  the future is refused. A package signed by another key stays only if
  `carried.txt` lists it, an official root vouches for the key and no
  revocation reaches it; any other signer is refused. The tool trusts the
  content of `D` as the build left it and guards against a leaked key. `cargo xtask image-repack IMAGE
  --packages D` writes the files of `D` over the `.stpkg` files of a
  boot image; the lengths are the same, and the tool checks that every other
  file and every other byte of the image is as it was.
- `cargo xtask abi [--check|--update|--freeze|--explain] [--release]` keeps the
  fingerprint of the ABI in `packages/abi.txt` (`format 1`, `series`, `state`
  and five SHA-256 sums). `libc` is the names `libc.so` exports (the size too
  for the objects of data); `layouts` the table that `tools/abi-layouts.c`
  writes when it is compiled for aarch64 with the headers of `libc.so` (sizes,
  alignments, offsets, the values of the constants programs read, and
  `<stafeto/display.h>` and `<stafeto/fast.h>`); `loader` the constants of
  `proto/loader`; `protocols` the `VERSION` of each crate of `proto/` the POSIX
  layer uses and the [system thread limit](smp.md) `abi::SYSTEM_THREADS`
  that bounds concurrent network callers; `numbers` the public constants,
  enums and structures of `lib/abi` and of those protocol crates, read from
  their sources, and the functions of `lib/abi` that lay a record out in
  registers, so that a number of the kernel, a method number, a moved field
  and a new layout version of a page each change it. `packages/methods.txt`
  records the methods of every protocol under its `VERSION`: `--update`
  refuses a set of methods that changed under the version it has, and a test
  of xtask holds the file to the sources. `--explain` writes the lines of each part to `target/abi/`. In a
  series that is `open` a change is printed and passes; after `--freeze` a
  change in the series of the version of the workspace fails the check with
  the part named, and the cure is the next minor version and `--update`. A
  greater series is started by `--update` (open). `--release` wants a frozen
  series equal to the series of the version. The check runs in `pkg-ci`.
  Every run also compares the layouts and constants of the headers of
  `libc.so` with those of musl 1.2.5 for aarch64 (`third-party/musl-headers`,
  fixed by `PIN`): `tools/musl-abi-check.py` derives every row from musl's
  headers (each macro and enumerator with its value, width and signedness, each
  structure, union and typedef with the size, alignment and the offset, width
  and signedness of its members, a structure with no tag by its typedef,
  `siginfo_t` by a written list of members, each prototype and variable, each
  string macro and the expansion of the function-like macros that use objects,
  the values of those that fold to a number, and the bytes of the static
  initialisers) and builds the same expressions against both sets of headers.
  Any difference outside `tools/musl-abi-allow.txt` fails the check (a line has
  a reason and the exact values of both sides, with no wildcard, and an entry
  that no difference matches fails too), and so does a function that a header
  declares and `libc.so` does not export (the known ones are in
  `tools/musl-abi-unexported.txt`). The names that relibc lacks are in
  `tools/musl-abi-missing.txt`, and a name that leaves relibc fails the check.
  A test of xtask changes a copy of musl's headers for each class of
  difference and expects the check to go red. `cargo xtask abi --musl [DIR]` runs that
  comparison alone against the headers in `DIR`, and `--bless` writes the list
  of absent names again.
- `cargo xtask pkg-identity` checks that the shell, games and network images
  and the packages give the same bytes, modes and owners at the same paths
  (the notices excepted), that the repository is whole and that
  two builds of a package agree but for the time and the signature of the
  trailer. It also carries: a published repository made of the packages of
  the run (signed by a first probe key), a build with `--previous` and one
  recipe changed on purpose on purpose, `pkg-sign` with a second probe key
  and `image-repack` into the full image. `cargo xtask dist-licenses` builds the release files, the repository and the
  full image without F-Stack, and checks that the archives of the base image, the full image and the Raspberry Pi 5
  carry the notices of the packages of their images and no others, that nothing
  without F-Stack holds a mark of F-Stack's notices and that the GPL packages come
  with their sources. `cargo xtask pkg-ci` runs `pkg-build`, `repo`, `abi --check`,
  `pkg-identity` and `dist-licenses` in a row;
  it is the job `pkg` of the CI.

### Publishing a third-party store

Choose a name of 1 to 31 characters from `a-z`, `0-9` and `-`. The device reserves `stafeto` for the official repository. Sign the packages and the index with the same dedicated Ed25519 key. For example, with packages already signed by `games-release` in `DIR`, run:

```sh
cargo xtask repo --repository games --from DIR --relative --serial 1 --key "$HOME/.stafeto-keys/games-release.key"
```

This signs the index and preserves the package signatures. Serve `INDEX`, `INDEX.sig`, the packages and their source files at the relative paths under one HTTPS address. Increase the serial on each update. Give the owner `games-release.pub` through an independent channel. As superuser on the device, run `pkg repo add games https://example.org/games games-release.pub`, compare the printed fingerprint with the publisher's and run `pkg update`. The client checks the signed header against `games`; the key is trusted for that store alone.

### Reproducible builds

Carrying by content (above) works when the same inputs give the same
installed bytes. xtask starts every `tools/build-*.py` with
`SOURCE_DATE_EPOCH=1767225600` (2026-01-01, a fixed number, since the time of
a commit would change the bytes with every commit) and `PYTHONHASHSEED=0`;
the environment of xtask itself and so the times of images and package tables
are unchanged. BusyBox and OpenSSL write the time of the build into the
program, and now write that fixed time. `cargo xtask pkg-repro` checks the
rest: it moves `target/` away, builds every package from an empty `target/`
into one directory, moves that `target/` away, builds again into another
directory, and prints per package `same` or `DIFFERS` with the first path (or
`meta <field>`) that differs and how many more do. It exits with an error if
any package differs. It runs on a runner: `gh workflow run probe.yml --ref
<branch> -f command=pkg-repro -f timeout=60` (it refuses outside GitHub
Actions without `--force`).

## Add a package

1. Write the build script in `tools/`, with the version, URL and SHA-256 taken
   from `tools/pkgdesc.py` (`pkgdesc.load("<name>")`).
2. Write `packages/<name>.toml` with the keys above.
3. If the package has a program of its own, add its build (stack size and
   features) to `PACKAGE_PROGRAMS` in `xtask/src/main.rs`.
4. Run `cargo xtask packages`, then `cargo xtask packages table`.

## Layers in the RAM file service

A package file shows its table `rootfs` as names of the tree of the RAM file service, a layer.
Attaching and detaching go through the layer session (`proto_fs::LAYERS`), which init gives to
the one client of `table::LAYER_CLIENTS` that asks for the name `ramfs/layers`. The session
carries `LayerStart` (method 51, with the operation, the layer number and the level the mapping
thread works at) and `LayerStep` (method 53) and nothing else; any other session that sends
them gets PERMISSION. Protocol version 20 adds the codes `CONFLICT` (a path is taken),
`BAD_LAYER` (the table or the container breaks a rule) and `BAD_MODE` (a set-ID, set-GID or
sticky bit, or an owner other than 0:0); the answer names the entry of the table.

An attach takes two descriptors, a memory object with read access and no write access and a
channel with NOTIFY, and runs in phases of bounded steps: the mapping (a thread of the service
maps the object, so no other client waits for it), the check of the table without any visible
change, and the insertion of the names, with a rollback on a conflict. A detach takes the names
out in the opposite order. A file that is still open, or a program that is loading, holds its
place: the open file reads to the end (it behaves as a deleted open file, `st_nlink` 0), and the
layer is unmapped and its client told with `notify(channel, 1)` only when the last holder has
let go. The names and the attributes of a layer are read-only (EROFS); a directory a layer
brings takes files of users, and a directory whose path exists is merged without changing it.

The object of a layer is the client's: the service reads the names and the bytes of files from it each time they are looked at. The check phase copies into the service everything the insertion needs (kinds, modes, file numbers, offsets and lengths, the bucket of each name), so what the client writes to its object after the check changes no mode, no length and no chain of the service. A client that writes into its object between the attach and the notification of the release can only make the names and the bytes of its own layer say something else, and the rule is that it does not. The object must have pages of its own (the window of a device is refused), a link has a target of 1 to 511 bytes without a NUL, and the content of an entry is never one of the package's own files. The tables the kernel prepays for the mappings of the layers are bounded by 160 pages of the quota of the service (2 MiB of a mapping take a page, and a window two more): the service answers NO_SPACE beyond them. One session of the layer client runs a job; another session of it gets BUSY, and the leaving of a session ends only its own job.

The limits: 64 layers, 4 096 entries in all layers, 1 024 in one, 256 directories that layers
create and no other name had. A step takes at most 16 entries of the check (512 bytes of
paths), 4 of the insertion (256 bytes of names, 1 link of a name chain) and 8 of the detach
(256 bytes of names); `cargo xtask layer-probe steps` checks that the longest step of the
service stays under 0.9 B and the longest layer step under 0.8 B on layers with paths of 511
bytes, names of 255 bytes in one bucket and 1 023 short names. The files of the boot image that
end in `.stpkg` are attached before the service registers, as layers 0x8000 and up that cannot
be detached.

## Images on layers

The packages of an image are files of its container, `<name>-<version>-<release>.stpkg`, the files
of `target/pkg/` that the repository of the same run is made of (a run of xtask builds each
package once, so the image, the index and `pkg-identity` see the same bytes). The table `rootfs`
of the image holds the paths of the system alone, the directories above them and the notices of the
system under `/usr/share/licenses/stafeto/` (the licences of the tree, `relibc-THIRD-PARTY-NOTICES`,
which is the file `THIRD-PARTY-NOTICES` of the container, and `crates/`). `rootfs::layered` splits
the list of an image in the table and the packages; a test checks that the two make the list.
`cargo xtask image-listing` writes the tree an image shows (path, mode, owner, SHA-256 of the
content, table and layers merged), so that two builds can be compared.

The name of a package file in a container is at most 32 bytes (`<name>-<version>-<release>.stpkg`);
a longer name stops the build of the image.

A probe that changes the bytes of a path of a package (the settings of nginx and nginx on the
stack, the CA file with the probe's authority in the image of the probe of TLS) gets a variant of
the package file, built for that image into `target/pkg/variants/<image>/` with the development key;
the variants go to no repository. A variant keeps the name, the version and the signature fields of
the package it varies, so it is only for the images of probes: the package service must not take one
for a release. A program that only a package names has no ELF file of its own
in the image, and the files of notices that an image holds for a program of its table
(`BUSYBOX-LICENSE`, `BASH-LICENSE` and the like) stay only where the table names the program;
`notices::image_has_package_notices` checks both cases. The files of a package carry the time of its
package file; a file of a package takes no new name (a hard link to it is EROFS).

`cargo xtask image base` builds `boot-base.img` (the ten base packages) and `cargo xtask image full`
`boot-full.img` (every package with files), both on `table-base` (the games table with the network
service) and on a machine with the network, the screen and the keyboard; `run` boots one in QEMU.
`cargo xtask pkg-identity` checks that each package file of both images is, byte for byte, the file
of the index, that their tables hold no path of a package, and that both boot: `ls -l /bin/doom`
and the text of the licence of freedoom in the full image, no `/bin/doom` in the base image, the
directories of `/usr/share/licenses`, the services of the screen and the keys, and no `not
attached` line of the service (every run of QEMU fails on that line, `qemu::Run`). The notices of
every package are checked whole in its package file (the licences of the packages linked into it
too, `pcre2` and `musl-fts` among them), and the container of an image holds no file of F-Stack's
notices. The full image runs on 1 GiB: its container of 54 MB leaves init's quota about 11 000 pages
smaller than the base image's. Init keeps `INIT_RESERVE_PAGES` of its quota free after the services
started (the line `init: free pages` after `init: services started`, which `pkg-identity` holds the
image to) and sizes the pool of the process service as the rest, never under `POOL_MIN_PAGES` (the
line `init: pool of posix`); the numbers of each image are in the report of the stage. Whoever starts the full image,
`run.sh` of its archive among them (stage 5 of subproject 5), passes `-m 1024`.

## The disk service

The packages of a running system live on a disk. `services/virtio-blk` (the
service `blk`) reads, writes and flushes the Virtio block device of QEMU's
`virt` machine for its clients; `proto/blk` (MIT) is its protocol. On VZ the
service is not built yet.

**Where the disk is.** `qemu::store` (`xtask/src/qemu.rs`) attaches a
`virtio-blk-pci` over a raw file at device 1 of bus 0, modern interface only,
INTx only, `cache=writeback`, `werror=report,rerror=report`. With
`highmem-ecam=off` (on every machine of xtask and in `tools/dist/run.sh`) the
function is at 0x3f00_8000, and its INTA is line 36. No firmware runs under
`-kernel`, so the driver measures BAR 4 (16 KiB), puts it at 0x1000_0000 and
turns decoding on (`virtio_pci::qemu`, `virtio_pci::Bar64`); only after the
reset of the device does it turn bus mastering on. Init gives the record
`blk` (`services/init/src/table/pkg.rs`) the windows `ecam` and `bar`, the
binding `irq` and one DMA object of 32 pages, uncached, and resets the device
itself when an instance ends. The service runs at level 39, above its client
`pkgd`, whose ceiling stays at 38 or less.

**The protocol.** The client makes a memory object of 64 KiB, gives it with
BUFFER (the service maps it for the session's life; one session holds it at
a time) and uses it as four cells of 16 KiB. READ and WRITE name a cell, a
count of 1 to 32 sectors of 512 bytes and a first sector; FLUSH names
nothing. Each answers WAIT k at once, and the device's interrupt brings the
result: the client takes it with TAKE k (READY, ARMED with a handle that
gets a notification, or the refusal `IO`), or drops it with CANCEL k. A cell
is busy from WAIT to TAKE; up to four reads and writes and one flush are
with the device at once. A WRITE is copied out of its cell before WAIT, and
a READ is copied into its cell when TAKE says READY, one copy of 16 KiB at
most in a step. The codes are `RANGE` 1101, `IO` 1102, `UNSUPPORTED` 1103,
`READ_ONLY` 1104, `INVALID` 1105, `NO_BUFFER` 1106, `EXISTS` 1107 and `BUSY`
1108, besides the codes of the wire.

**What FLUSH means.** A WRITE that says READY says that the device took the
data, which may lie in its cache until a power loss. A FLUSH that says READY
says that the device answered OK to a flush, and every write that had its
answer before the service took the FLUSH is on the medium (Virtio 1.2,
5.2.6). The service keeps the order: a FLUSH is refused with `BUSY` while a
write is with the device, and a WRITE while a flush is. A client that must
survive a power loss writes all its data, takes every WRITE, flushes, takes
the FLUSH, and only then writes the next step. A disk without the flush
feature has the flag cleared in INFO and answers `UNSUPPORTED` to FLUSH; a
client that needs durability refuses to write there. The host side must pass
the flush on: `cache=unsafe` swallows it, and the VZ block device needs
`synchronizationMode: .full` for the same reason.

**Running it.** `cargo xtask blk-probe [--hvf]` runs the probe (`tests/blk-probe`) in
three runs of the machine: a pattern of 4 MiB and the last 32 sectors of a
disk of 64 MiB written, flushed and marked; the same file read again after a
new start of QEMU and a restart of the service (CRASH); and the errors of the
host's `blkdebug` (the first flush and the first read of sector 4096 fail)
reaching the client, with a throttle that holds the third write for a second so
that a FLUSH meets a write at the device. Under `-icount` the service prints each new longest step
of its loop, and no kind may pass 18,369 ticks, 0.9 of term B. The jobs of the
CI are `blk-probe`, `blk-probe GICv3` and `blk-faults`.
`cargo xtask run --store` attaches the file `target/store-<image>.img`
(512 MiB, sparse) to the image it boots, and `--fresh-store` makes it new;
only an image whose table has the record `blk` uses it.

### The store in memory

The image for EC2 (`table-aws`) keeps the package store on a memory disk. Its `blk` record runs
`services/mem-blk`: the same protocol as the Virtio driver (`proto/blk`), with the sectors in a
memory object of 256 MiB (`pkg::MEMORY_STORE_BYTES`) that the service makes before it registers.
The object is zero at the start, so `pkgd` formats it, and it is gone with the service: the
record never restarts it, since a new instance would show a running `pkgd` an empty disk. The
packages installed with `pkg` are gone after a reboot, since their store is in memory whatever the root holds; the service
says so on the console (`mem-blk: 524288 sectors in memory; installed packages are gone after a
reboot`). The official repository is the one of the series, `/etc/pkg/official` as in the base
image. The optional data volume keeps the SSH host key, `/data` and changes to the layered root.
`cargo xtask pkg-probe memory` runs the install steps on this store (init's feature
`memory-store` turns the base table's disk into the memory disk, on the 2 GiB machine with no
disk), removes Doom, installs it again, and boots the machine anew: the store holds no package
and no file of Doom is there.

`proto/blk` is version 2: version 2 added ID, the name of the device. A disk service and a client
of different versions do not talk: the service answers every request BAD_VERSION. `datafs` then
prints `datafs: no disk: the disk service speaks another version of proto/blk` (a `datafs` of the
series before prints `the disk service refused the buffer`), and the volume is not there. The
services and their clients of one image are built from one tree.

### The store on an NVMe disk

`services/nvme` (the program `nvme-blk`) is the `blk` of an image whose store is an NVMe disk: the
same protocol as the Virtio driver (`proto/blk` version 2), over the library `lib/nvme`. Init finds
the controller by its PCI id and its index in the walk of the bus (`At::Bar`, `At::Config`), and
gives the service BAR 0, the function's page of configuration, the two MSI-X vectors (vector 0 for
the admin queue, vector 1 for the I/O pair) and two DMA objects: the queues of 32 KiB, uncached,
and the four cells of 16 KiB, cached (the DMA is coherent on EC2 and under QEMU). A completion is
found by the interrupt of vector 1, or by the timer, which looks at the queue every 500 us while a
command is out and no completion has come (and is the only way without MSI-X). A disk with blocks
of 4 KiB reports `block` 4096, and a request that does not begin and end on a block is `INVALID`.
`FLUSH` goes to the controller when it has a volatile write cache (VWC) and is done when the
writes before it are, otherwise. The service is at level 39 with the budget `serve`, 100 us of each
10 ms on CPU 0 (1 %, so the sum of CPU 0 in the shell image is 72 % of the 75 % the table allows). The layer service (`layerd`, init's feature `layered-root`, on in the shell images since the index builds fast, issue 657) takes 50 us of each 10 ms on CPU 0 (0.5 %, the loop's `serve`): the table of EC2 is then at the 75 % the budgets may take, with the reserve of 3 % for the process and package services whole.
Init stops the controller with a normal shutdown (`CC.SHN`, confirmed by `CSTS.SHST`) and `CC` 0
before it lets the DMA objects of an instance that ended go. The controller names the time a normal shutdown may take (RTD3E, Identify Controller bytes 88..92, in microseconds). The service leaves that time beside its cache debt, and init waits that long and 500 ms more, 30 s at most; in a stop of the system the wait ends 5 s before the stop does, and each controller gets 2.5 s at least. Outside a stop each gets 5 s at least, the default of Linux. A controller that names no time, and one whose service ended before it identified the controller, get 5 s outside a stop and 2.5 s inside one. A controller whose CSTS reads all ones is gone and is not waited for; one whose CSTS.CFS is set has failed and gets 2.5 s. The driver's own shutdown, of a controller that holds another disk, follows the same time from 5 s to 30 s, and a controller with CFS set gets 5 s there. In a stop of the system the drives of one wave shut down at the same time: once their services ended, init writes CC.SHN to each before it waits for the first. While `datafs` connects to its disk service again, its watch of its own worker counts that as progress, however long the device takes to stop and the controller to come up. The service writes to the whole disk
it is given: the table names the data disk, and a disk with a system on it is never named.

**The data volume.** The data file service (`datafs`, the files of `/data`) connects to the service
`datadisk`, the NVMe record of the data volume. On EC2 the data volume is a second EBS volume. No
record of the image holds the PCI function of the root volume; `datadisk` takes it only in the search for its
volume (below) and writes nothing to it; where no function has the name and the root volume's is the
last one tried, the record keeps that function until the machine starts again, its controller off. The name `blk` stays with the disk of the package service (`pkgd`, which keeps to the
memory disk on EC2), and the data volume never has it. The record names the identity of the volume it
may serve, in the own arguments after the two physical addresses: a kind byte and a value. Kind 1 is the
serial number of the controller (Identify Controller bytes 4..24; QEMU's `serial=stafeto-data`), kind 2
the name of the block device that EBS puts into the vendor specific area (bytes 3072..3104, `sdf` or
`/dev/sdf`, padded with spaces or zeros; both spellings of one name are the same name, any other value
must be equal), and no bytes at all or kind 0 means no check, which only the record `blk` may have (a test of the tables refuses a record `datadisk` without kind 1 or 2 and a value; a value longer than its field matches nothing). `nvme-blk` compares the identity
once the controller is up and before it takes a request. A controller that does not show the wanted
identity, with no further function to try, is registered all the same: the service shuts the controller
down (`CC.SHN`, then `CC` 0, confirmed by `CSTS.RDY` 0), turns bus mastering off (also where the
controller does not confirm), prints one line
(`nvme: datadisk is not the data volume, left alone`), answers every request with the code IO, and issues
no write and no format. It does not restart, so init has no loop to run.

The record `datadisk` is optional on a platform (`Platform::optional`): a machine with no second
controller has no such service, init leaves the record out and takes the name off the connections of
`datafs`, and `datafs` says `no disk`, registers, and answers every request with `not mounted`. The host
key service then keeps no key, and the key of the node is new on each boot. A wrong or missing volume
costs the data of the node and nothing else. A data volume attached after the boot is not used until the next boot: `datafs` connects once and init resolves the table once.

`cargo xtask nvme-persist key` runs the host key service (`datakey`) on the same kind of disk as the data volume of `datafs`: the first boot keeps the key that a stand-in for the boot script of Dropbear made, the second boot restores it, and the fingerprint line is the same on both. `key nodisk` boots with no data controller (the key is new on each of two boots, and nothing restarts); `key wrongdisk` gives the controller another serial number over a file that stands for the ESP (the line `left alone` appears and the SHA-256 of the file is the same after the boot); `key wrongdisk blank` is the same with the first MiB of the file zeroed (a disk that `datafs` would take for blank and partition), and `key wrongdisk blank breaks` must fail because the SHA-256 of that file changed; `key wrongdisk breaks` builds the service with the feature `break-nvme-identity`, which makes the check always pass, and the case must then fail. `key foreign` gives the controller the serial the record wants over a file shaped like a fresh volume of EC2 (the first and the last 4 KiB zero, bytes that are not zero between): `datafs` prints `datafs: foreign at sector 8 offset 0` and `datafs: lba1 zero lba-last zero` (the place of the first byte that is not zero and whether sector 1 and the last sector hold anything; no byte of the disk is printed), leaves the file alone, and the key is new on each of two boots. `key image` makes the data volume the way the AMI carries it (`cargo xtask data-image`) and boots twice: no line of partitioning or formatting, the key saved, then restored; `key image grown` makes the file 1 GiB longer first, as an enlarged volume is, and the first boot prints one line that the backup of the table moved to the end of the disk. `cargo xtask nvme-persist blk-probe` runs the probe of the disk service (`tests/blk-probe`) over the NVMe disk, with a CRASH and a restart of the service. The NVMe service also refuses a FLUSH before BUFFER with NO_BUFFER; a second image builds it with `break-nvme-flush-without-buffer`, and the probe must fail.
`cargo xtask nvme-persist` runs the whole scenario of the store probe on QEMU's `EFI` machine with
a second NVMe controller over a file, stops QEMU once the probe has ended and nothing is in flight, and
starts the machine again on the same file: the probe finds the installed package running (`lba4096` and `mdts1` run it on a disk of 4 KiB blocks
and with a transfer limit of 8 KiB; `breaks` runs a service that writes one sector off, which the
probe must catch). The probe shows that what the service wrote is read back after a restart of the
machine; it does not cut a write short, and a service that never sends FLUSH would pass it. The survival
of the store format over a cut at each point of a write is shown by `cargo xtask store-crash` (13 crash
points, on the Virtio disk). The service writes the whole disk it serves, so the check of the volume's
identity stands before every use of it. The partitions of one disk (windows of `nvme-blk` by partition) wait for the
move of `pkgd` to the disk.

**The data volume on EC2.** Each instance gets this volume, 2 GiB of gp3 billed to the launching account (about 0.19 USD a month in eu-central-1, approximate), deleted with the instance; `--no-data-volume` or a NoDevice mapping (below) launches without it. The image registered for EC2 carries a second block device mapping,
`/dev/sdf`: a gp3 volume made from the second snapshot of the image, with `DeleteOnTermination`, made at each launch and removed
with the instance. The snapshot holds the data volume ready: the table of `datafs` (the partitions `store` and `data`) and an empty file system with the attribute `FORMATTED` on `data`. `cargo xtask data-image <path> [--size 2G]` makes the file offline by running `datafs::volume::open` on a file, the code of the first boot of a blank disk, so no second formatter exists; the GUIDs of the disk and the partitions come from a fixed seed (the same in every image) and the file holds no time, so the output is the same on every run. `cargo xtask aws image` uploads the file as a snapshot after the boot disk's and registers `/dev/sdf` from it. Nitro showed the volume as the second NVMe function (`1d0f:8061`, walk index 1; the root volume was index 0) in the measured walk order. The record takes that index as a hint (below), and EBS writes `sdf` into Identify Controller bytes
3072..3104 (`sdf` and 29 spaces; the root volume reads `xvda` and spaces). The record `datadisk` of
`table/aws.rs` asks for the EBS name `sdf` (kind 2), `datafs` and `datakey` follow it, and the boot
script of Dropbear starts once `datakey` is ready (the launcher waits for it for 30 s). The first boot
mounts the volume (`datafs: data volume mounted`, with no line of formatting) and `datakey` keeps the host key that the boot script made (`datakey: host key saved to
/data`). Every later boot, after a reboot or after a stop and start, mounts the volume and puts the key
back (`datakey: host key restored from /data`), so the fingerprint of the line `ssh: host key SHA256:`
stays the same. The first boot saves the key two seconds after the first `dropbear` line (two equal looks, one a second): an instance that is stopped or rebooted inside that time, before `datakey: host key saved to /data`, keeps no key, and the next boot makes a new one. If the bring-up of the disk takes longer than the 30 s the launcher waits, the boot script makes a key of its own, and `datakey` leaves `/etc/dropbear` as it is (the line `datakey: /etc/dropbear has a key already, the key of /data is not restored`): the next boot restores the key of the volume. `datafs` watches its worker: when a job is waiting and no disk call has completed for 20 s (the start of the service excluded), it prints a line, exits with code 6, and init starts it again, which mounts the volume anew. A long job with steady disk calls, such as the walk of a large file system, is never cut short. The same table is mirrored for QEMU (`table-aws-qemu`, `cargo xtask net-try`), where
the volume is a second NVMe controller with the serial `stafeto-data`.

**Finding the function (stafeto#431).** The order of the walk is no promise of EC2, so init probes for the name. When the function at the hint has another name, the disk service ends with exit code 9 before it has written anything to the volume, and init, once the device is stopped, gives the record the next NVMe function of the walk that no other record holds, four functions at most with the hint. Only that exit code moves the record: a driver that fails, hangs or is killed starts again on the same function. A move counts neither towards `broken` nor towards the restart pause. The first instance whose name matches says READY, and the record stays on its function until the machine starts again; a client's CONNECT waits for that READY, so no client reaches a disk service on another volume. The search is bounded in time: it ends at the first failure that comes 120 s or more after the first start of the record, a move to the next function apart (twice what the disk service gives one bring-up, so that an honest slow disk is still found). Init then marks the record broken (`init: datadisk ...; broken: not found within 120 s, its clients go on without it`), stops the controller and refuses the CONNECT requests it held, and `datafs` runs without a volume. A controller that fails slowly never reaches five failures in 60 s, and this bound is what ends its search. With no volume of that name the service of the last function stays and refuses every request, its controller shut down. A function at the hint that cannot be placed (a BAR too small) is passed over for the next one. The image of EC2 holds no record over the root volume, so its controller is reached only when the hint's function has another name or cannot be placed: its BAR is measured at the start, and the bring-up enables it, sends Identify and Set Features and makes a queue pair, with no command that reads or writes the volume. `cargo xtask data-probe walk` runs this on QEMU with a third volume before and after the data disk; the order of the functions and the names on EC2 are shown by a run there.

A new unencrypted gp3 volume does not read as zeros past its first 4 KiB (measured on a t4g.small: the first 4 KiB are zero and the bytes after them are not, different on each volume and the same on each read), and `datafs` does not treat such a volume as blank. The test for a blank disk stays strict on every platform (no table and the first 1 MiB all zero), because a weaker one would format a disk that holds a file system or data of its own. A volume that EBS makes from a snapshot reads as the snapshot does, which is why the image carries the volume made.

What `datafs` does with the disk it is given:

| State of the disk | What `datafs` does |
| --- | --- |
| A volume from the snapshot of the image (a table of `datafs`, `FORMATTED` set) | Mounts it from the first boot, writes nothing |
| The same volume enlarged at launch | Mounts it and rewrites the table: moves the backup copy of the table to the new end of the disk (the entries first, then the backup header, then the primary header, then the old backup header is cleared, with a flush between the steps), keeps the partitions as large as they were, and mounts |
| A volume of the user's own with a table of `datafs` and `FORMATTED` set on `data` | Mounts it |
| A table of `datafs` whose `data` partition lacks `FORMATTED` | Formats `data`, sets `FORMATTED` and mounts (the table is written once, for the attribute) |
| A blank disk (no table, the first 1 MiB zero), as under QEMU | Writes the table, formats `data`, sets `FORMATTED` and mounts |
| A valid table with no partition of `datafs` | Writes nothing (`no data partition in the table`) |
| A `data` partition with `FORMATTED` that does not mount | Writes nothing (`the data volume does not mount, left alone`) |
| Any other disk: a fresh gp3 volume, a file system, a table of another system, data | Writes nothing and prints `datafs: foreign at sector S offset O`, the line `datafs: lba1 ... lba-last ...` (whether those two sectors are zero) and `datafs: the disk holds something else, left alone and unused in this release`; the host key lives for one boot |
| No volume (`--no-data-volume`) | `datafs: no disk`; the host key lives for one boot |

A damaged primary header on an enlarged volume is not a table (the backup is no longer at the end), so the disk reads as something else and is left alone. No disk without a table of `datafs` is ever written, unless it is blank in the strict sense (no table, the first 1 MiB zero). A table of `datafs` can be rewritten (its attribute set, its backup moved), and a `data` partition of it without `FORMATTED` is formatted. A disk that is smaller than the one the table was made on has no table that `datafs` takes, and is left alone. Turning a volume that looks blank into a data volume of stafeto by hand (`data format --yes-destroy`) is not built in this release (issue 434).

To launch an instance without the data volume, map the device to nothing:
`--block-device-mappings DeviceName=/dev/sdf,NoDevice=` (`cargo xtask aws boot --no-data-volume` does it).
Init then leaves `datadisk` out (`init: left out: datadisk`), `datafs` says `no disk`, and the host key
is new at every boot. To make the volume larger, give the launch a mapping of the same device name with a larger `VolumeSize`, for example `DeviceName=/dev/sdf,Ebs={VolumeSize=8,VolumeType=gp3,DeleteOnTermination=true}`: the mapping of the launch changes the size and the volume still comes from the snapshot of the image (`tools/aws/try-check.sh` has the launch to confirm it). The first boot moves the backup of the table to the end of the larger disk and mounts the volume; the partitions keep the size they have, so the extra space is not used in this release. `cargo xtask aws boot --data-volume-size GIB` (2 to 32 GiB; the cap protects the monthly budget) sends that mapping, and `--blank-volume GIB` (1 to 32 GiB) makes a second, blank volume in the zone of the instance, tags and journals it like every resource of the session (a volume the command made and died before journaling is found by its tags at the next `clean`), and attaches it as `/dev/sdg` (it goes with the instance). The try-out command adds the volumes to the hourly estimate it prints. `cargo xtask aws clean --session S --keep-image` removes the instance, volumes, group and key pair of the session and keeps the image and its snapshots, so a second launch needs no second build. `cargo xtask aws sweep` lists every resource tagged `project=stafeto`; with `--remove` it deletes the ones that are in a journal, and a tagged resource in no journal is listed, refused by the guard and left for you to remove by hand. A volume that is attached after the boot is used from the
next boot. A different volume in the second NVMe function (the root volume where the data volume should be)
shows another name: the search moves on to the next function, and a volume with another name is never
read or written.

## The data file service

This section describes what `datafs` (`services/datafs` over `lib/datafs`, protocol `proto/data`) does in the series 0.6. The disk, the table and the first boot are described above; what a POSIX program gets from the volume is in `docs/data.md`.

**Protocol version 3.** The version is `proto_data::VERSION` (3). Methods 1 to 24 are those of version 2 and never change; version 3 adds BIND, CHMOD, CHOWN, FCHMOD, FCHOWN, UTIMENS, FUTIMENS, ACCESS, WHERE, SESSION and VERIFY_SESSION (25 to 35) and the stat record of 64 bytes with a mode, an owner, a group, a file number and three times. The fifteen rules of identity, permissions, creation, times, limits and downgrade are in the text of `proto/data/src/lib.rs`; this section only summarizes them and does not restate them.

**Protocol version 4.** The version is `proto_data::VERSION` (4) in the series 0.7. Methods 1 to 35 are unchanged; version 4 adds WINDOW (36), READ_INTO, PREAD_INTO, WRITE_FROM and PWRITE_FROM (37 to 40), RELEASE (41), OPEN_NUMBERED (42) and MKDIR_NUMBERED (43), the status NO_WINDOW (1224) and the flags MORE, LAPSED and UNLEASED. A call of any size goes in parts of up to 64 KiB through a window of 128 KiB (two cells) of the session's process, under a lease on the file; the rules of leases, the limits (4 leases for a session, 64 in all) and the timers are in `proto/data/src/lib.rs`, `lib/datafs/src/server/lease.rs` and `docs/data.md`.

**Protocol version 5.** The version was 5 in the series 0.11. Methods 1 to 49 are unchanged; version 5 adds STATS (50): the state and the counts of the volume for the system metrics, open to every session and answered without a job or a read of the disk. Counts only: no name of a file, a path or a user. A later version may refuse STATS with PERMISSION or bring the figures up to date less often: a reader takes a refusal to mean that there are no figures and goes on without them.

**Protocol version 7.** The version is `proto_data::VERSION` (7) in the series 0.12. Methods 1 to 50 are unchanged; version 6 added LEND (51): a session of a service says the level of who waits behind its requests, and the data file service lends its worker that level, 30 at most (docs/levels.md). A session of a program gets PERMISSION. Version 7 adds EMPTY (52), OPEN_INTO (53) and DROP_EMPTY (54): a session makes an empty place, a client of the service opens a file into it for the process it names, and may give the file another name in the same request (PLACE_LAPSED when the identity of that session is gone), and DROP_EMPTY closes the places still empty and unbinds the session, for the moment an image is replaced.

**Identities.** A session has one of two kinds of client and no third. A native client of the list that init keeps has its session marked in the label (`SERVICE` set, `OWN` clear): it is user 0, group 0, with no supplementary groups and no file size limit. A POSIX program never gets the mark. Every other session is bound to a process: SESSION (through the root channel, which makes a session already bound) or BIND (on a session that CLONE made, and again after a lapse) carries a copy of the caller's identity session of the process service, and the service asks the process service through its notary session whether it vouches for it. The binding keeps the PID, the six identifiers, the supplementary groups, the file size limit and the root of the expenditure, together with the generation of the record. The generation is read again before each job, so a request sent after `setuid` returned is checked by the new identity. The binding lapses when the process service no longer vouches for the copy (the process executed a new image or exited): the session then answers NOT_BOUND to every request that needs an identity until the layer sends BIND with a fresh copy. A session made by CLONE inherits neither the mark nor the identity.

**The attribute record and the closed default.** Each entry carries one user attribute (type 0x70) of exactly 48 bytes: format, owner, group, mode, file number and three times. Only a record of exactly 48 bytes is read as one. An entry with no attribute, or with an attribute of another size or format, reads as the closed default: owner 0, group 0, mode 0700 for a directory and 0600 for a file (the root 0755), and a number derived from its path. Such an entry is never rewritten by the service: a request that would write its attribute (CHMOD, CHOWN, UTIMENS, the time of a write) answers CORRUPT. A cut between the commit that names a new entry and the commit that writes its attribute leaves an entry of this kind. The root carries a format mark (type 0x66) and the counter of file numbers (type 0x69), which the service takes in blocks of `INO_BLOCK`.

**Inline files.** littlefs keeps a small file inside the pair of its directory by default, and the part A build and the 0.5 release did so. The service sets `inline_max` off (a file of any size has a block of its own) because many small files made many pairs. littlefs 2.11.3 loses a write at the start or in the middle of an old inline file once it is off (the close answers CORRUPT and the old bytes stay), so a job of the service after READY (one entry a step, requests served between the steps) moves out every non-empty inline file (open for writing, seek to the end, write no byte; one commit) and gives every entry its record, then writes the mark 4; READY waits only for reading the mark and counting the pairs. An entry the job has not reached reads as the closed default with the number its path gives, and its record is that same one, so a program sees the same owner, mode, times and `st_ino` before and after; an inline file is moved out whenever it is opened for writing or truncation, whatever the mark says (the check is a flag in memory after the open), so a volume that holds one with the mark 4 or after an abandoned job loses no write. A cut leaves the mark as it was and the job starts again at the next mount. The walk costs about 27 reads for each file and about 62 more for each file it moves (600 small files in 6 directories: 37,000 reads), as a job and not before READY. A service of the part A build refuses a volume with the mark 4. A moved file takes a block: on a nearly full volume that is ENOSPC for a caller who is not user 0.

**The volume formats.** A volume of the 0.5 release has no attributes and no mark. At the first mount of this service the conversion job (above) writes the closed default on every entry that has none, with the number its path gives, after READY, then the mark 4; a cut in between starts the job again at the next mount and the entries done keep their records. The walk goes to any depth a path can have (506 bytes: 253 levels), so no entry the service can name is left on the default; one with a path over the limit cannot be named by a client at all. A volume whose mark is above the format of this service was written by a later one: the service mounts nothing of it, writes nothing and answers NOT_READY to every request.

**Limits.** The service holds 128 sessions, 256 descriptions and 128 open files of the volume (32 open directories) at most; one process tree holds at most 96 distinct descriptions, and the last 8 descriptions and the last 4 files of the volume are kept for native clients (a program is TABLE_FULL at 248 descriptions and at 124 files); the last 4 places of the table of sessions are kept for native clients (a process tree that asks for one more session or clone gets TABLE_FULL). A user other than 0 holds 64 sessions at most and leaves 24 places free, and 16 are for the clones of unbound sessions of user 0 or of nobody (#1837). A session holds at least `HELD_MAX` (32) descriptions, a client of init at most 32 live clones, a process tree 48 distinct descriptions (the service allows 96) and 8 unspent passes; these are minimums that the service may raise inside the frozen series (the tables of open files and directories grew from 24 and 16 to 64 and 32 for the stack of layers, and later to 128 open files and 256 descriptions with 64 for a session, which added 398 KiB of data and `.bss`, at about 4.3 KiB for each open file of littlefs: the `.bss` of the service grew by 187,016 bytes (2,481,817 to 2,668,833), and the line `datafs: READY` and a line when a table passes 50, 75 and 90 percent say how many sessions, descriptions and open files were in use at most). A directory holds at most 1,024 entries (a create past it is NO_SPACE). A volume has at most 2,048 metadata pairs (`PAIRS_MAX`) and 1,024 directories (`DIRS_MAX`, the root and the hidden directory of the service among them). A directory is a pair and a large directory splits into more; a file has a block of its own (`inline_max` is off: its data never goes inside a pair, so a file is at least 4 KiB), and its name and 48-byte record take a share of a pair: 16 names of 8 bytes, 14 of 16, 11 of 32, 9 of 64 and 3 of 255 bytes to a pair (measured). Removing a directory looks the pair before it up in the list of all pairs, about 3.2 reads for each pair of the volume, so the pairs bound the longest single job (about 6,700 reads at 2,100 pairs: 0.67 s at 10,000 reads a second, 2.2 s on EBS gp3) and the directories bound the series of a `rm -rf` (1.5 reads for each directory for each pair: 3.3 million reads for 1,010 directories behind 2,148 pairs, 18 minutes at 3,000 reads a second). The 1,024 directories include the root and the hidden directory of the service. At the cap of pairs MKDIR, the creation of a file, a RENAME into another directory and a RENAME to a longer name answer NO_SPACE (ENOSPC for a program); at the cap of directories only MKDIR does; a removal, a write, a truncation, a change of mode or times and a RENAME that does not lengthen the name never do. The service counts pairs and directories exactly at the mount, at each refresh walk and before it first refuses (about two reads for each pair, 6,000 at the cap), keeps an estimate of the pairs between counts (the count plus 2 for each MKDIR and 1 for each creation, each RENAME into another directory and each RENAME that lengthens the name) and refuses only on an exact count; after a confirmed refusal it counts again only after the first removal. The directories are followed exactly (+1 MKDIR, -1 RMDIR). The line `datafs: pairs N of 2048, directories M of 1024` tells each count, and `datafs: the recount found M directories where the service had followed N` tells a difference. Near the cap a creation whose estimate has reached it counts the pairs inside its own job (4,000 to 6,000 reads: 1.5 to 2 s on gp3), and a MKDIR over the directory cap counts too before it refuses. The estimate can fall short by 0 or 1 (a first write into an empty file grows its pair by 8 bytes; a same-size CHMOD can compact and split a pair that was over half a block), so the count can pass 2,048 by that much until the next refresh walk. A volume of an older release that has more mounts and works; only the creations are refused. For a user: /data holds up to 1,024 directories and about 20,000 to 30,000 files with names up to 32 bytes (about 6,000 with names of 255 bytes), up to 1,024 entries in a directory; every file takes at least 4 KiB. Beyond that creation answers ENOSPC; removal always works. One removal takes up to about 2 s on EBS gp3, a tree of a thousand directories up to about a quarter of an hour. A path is at most 506 bytes, which is 253 components of one letter, and a name at most 255 bytes. A file is at most 2^31 - 1 bytes. The service runs 24 jobs at once: 4 places are kept for native clients, a session may have 4 in flight and a process tree 8 (a request over a share answers BUSY, which the layer asks again for a second). The SESSION requests of the root channel over the tree's share wait in a queue of 32 in the order they came, and VERIFY_SESSION takes its job under the same rules. The reserve of 64 blocks (`RESERVE_BLOCKS`): with fewer free blocks left, a caller other than user 0 gets NO_SPACE for a create, a rename and a change of attributes, and for a write after the bytes that fit, because each of these may split or compact a pair of metadata blocks. User 0 does all of them into the reserve, and UNLINK and RMDIR pass always. The stack of layers costs directories: a change below a directory of a frozen layer makes that directory in the live layer again (one directory of the 1,024 of `DIRS_MAX` for each directory of the path that the live layer lacks, with the number, owner, group, mode and times of the frozen one), and a directory a program removes costs the removal of up to 2 s as before (on the volume the frozen directory stays, the live layer gets a mark).

**The layer files (C5 part B).** A frozen layer of the user, `/.layers/NN`, has two files beside it on the volume: `NN.MANIFEST` and `NN.INODES`, both written by the layer service and hidden from programs like the layer directories. The MANIFEST is the exact image of the layer: one line `<sum or -> <size> <mode, 6 octal digits> <uid> <gid> <path>` for each entry below the root of the layer, the path absolute and last on the line. The sum is the fs-verity digest of the file (SHA-256, blocks of 4,096 bytes, no salt: the value `fsverity digest` prints, 64 hex digits), a directory has `-` and size 0, and the marks of deletion, the opaque marker and the files of links are lines of plain files, as they lie on the volume. The order is canonical: depth first, a directory before its contents, the names of one directory in the order of their bytes. INODES holds the number of each entry, 8 bytes, low byte first, in the order of the lines. The root of a layer is the SHA-256 of the bytes of its MANIFEST. The chain id of the layer at the bottom of the main stack is its root, and any other layer has the SHA-256 of the text `sha256:<chain id of its parent in hex> sha256:<its root in hex>` (the form of OCI). The numbers are no part of the root, so a layer imported with other numbers has the same root. The layer is sealed in the background by the worker thread of the service, which walks the layer, hashes each file in cells of 64 KiB, writes the two files in `work/`, syncs them, renames them in place and then asks for the COMPOSITION in which the layer is `sealed` with its root, chain id and bytes. The cost is one software SHA-256 for each 4 KiB (136,446 ticks under `-icount`, so a layer of 64 MiB takes about 2.2 G ticks) and the reads of the files. A cut at any point is resumed: the start queues a seal for every frozen layer that is unsealed, and a MANIFEST left beside an unsealed layer is written over. The start builds a sealed layer from its MANIFEST with no listing of its directories and no read of any file: the worker reads the MANIFEST twice (the first time to hash it, hold its lines to the format and the order and find the opaque directories, the second to give the loop its lines with their numbers), so a build of the layers of 8,192 names reads their MANIFESTs twice and takes a fraction of the steps the listings took. A layer whose MANIFEST or INODES is missing, or whose MANIFEST has another root than COMPOSITION, is not built: the root is raised to the layer below it (that layer and every layer above it in the main stack become deferred, a new empty live layer stands on the last layer that matched, and STATUS says DEGRADED), and the build starts again. A CHECK walks a sealed layer and compares each line it makes with the MANIFEST and the root of the MANIFEST with COMPOSITION; the first difference stops it, names the path, and marks the layer `damaged` in COMPOSITION (LIST shows it); the root is never raised by a check, since a change of the root under running programs is the owner's decision. The service queues a check of all the layers at the first quiet moment after its READY (no request for two seconds, so the programs of the start have the data file service first), and again after each day of uptime.

**Rollback, removal and squash (C5 part C).** The write of COMPOSITION is the work of the copy thread (the worker, at level 33 under the budget `copy` on CPU 1, at 2, the level of the ordinary programs, when the record has no such budget, and lent the level of the request it serves), which has no hashing: the hasher thread (the seals, the checks, the load of a MANIFEST, the merge and the join of a SQUASH, the removal of layers) works at 33 under the budget `work` on CPU 1 (at 1 when the record has no such budget), above the POSIX programs and below the worker of the data file service (33), which it calls; each has a data session and a window of its own. The number of the next layer is the next that no line of COMPOSITION holds and that has no `/.layers/NN`, `NN.MANIFEST` or `NN.INODES` on the volume, so the numbers wrap after 99 and a layer that was removed gives its number again (three calls of the copy thread for each number it looks at). The order of the layers of the names is their place in the stack: the layer of a SQUASH has a number of its own and stands above the layers it merges, and the live layer of a volume that wrapped may have a smaller number than a frozen one. A volume holds 16 layers; while a SQUASH runs it has a 17th line, the new layer in the state `squash` (its note holds the number of the lowest layer of the range), and `COMPOSITION` stays under 8 KiB. REMOVE costs one call to the data file service for each file and directory, bottom up, and an `rmdir` may take up to 2 s on a large volume (stafeto#646); the layers count against the 16 until their lines are dropped. A SQUASH reads each MANIFEST twice (the first pass collects the marks and the opaque markers, which may come after the names they hide in the canonical order) and moves the names into the new layer with one RENAME (MKDIR_NUMBERED for a directory) for each, the marks and the opaque markers last; it reads no file and copies no byte, and needs no space for data. It makes the directories of the merged view in the new layer before the layers of the range go, so the volume needs room for them (a data volume holds 1,024 directories in all, `datafs: pairs N of 2048, directories M of 1024`). A cut at any point of it is resumed at the next start from `work/qNN`, the list of its moves.

**Times.** The service takes the time of the next job from the page of CLOCK_REALTIME of the clock service, which it maps read-only and reads with no call. A time never goes back. A machine with no clock service (the tables of the volume probes) has no page, and the times are the monotonic count of the machine in nanoseconds since it started: small numbers that differ between boots, as if the volume were made in January 1970.

**Paths: `.` and `..`.** The service drops a `.` component and an empty one, and answers INVALID for a `..` component. It walks each path once from the root, and the entries of the walk must be the components one for one. littlefs resolves `..` lexically and never looks up the name it skips, so `/a/ghost/..` would resolve to `/a` and hide that `ghost` is missing. The POSIX layer normalizes a path before it sends it. Search permission is checked on every directory the walk reached before any answer about a name, so a refused directory answers ACCESS whatever is below it.

**The vendored littlefs.** The copy of littlefs in `third-party/littlefs` is the release 2.11.3 with one change: four functions that only read (`lfs_dir_read_attr`, `lfs_stat_attr`, `lfs_path_attrs` and `lfs_fs_pairs`, which counts the metadata pairs and the directories) and a split of `lfs_dir_find`, which add no field and change nothing on the disk. They let a lookup and a directory listing read the attribute of an entry from the pair already fetched. Three optional fields of `lfs_config` follow in the series 0.7: `ctz_hints` (16 wayposts into the skip list of an open file, which brings a sequential read to 2.00 reads a block), `trust_prog` (no read back of a block after a program, for a disk that reports every failed write) and `pred_buffer` (a map of the pair before each metadata pair, so that the removal or the move of a directory does not walk the list of pairs). All three are off in a zeroed configuration, the disk format is the same, and `docs/data.md` gives the costs. The change, its diff and its licence notes are in `third-party/littlefs/STAFETO-CHANGES.md`.

**Costs.** Block reads of the host test `tests_perm::costs_of_the_common_jobs` (a user 1000, reads of 4096 bytes, one walk of the path, a read costing 0.1 ms in the derived column of the table):

| Job | Reads | Programs | Erases |
|---|---:|---:|---:|
| stat at depth 2 | 8 | 0 | 0 |
| stat at depth 9, cold | 29 | 0 | 0 |
| open and close an existing file | 14 | 0 | 0 |
| create a file with its attribute | 37 | 4 | 1 |
| mkdir with its attribute | 23 | 4 | 1 |
| chmod | 12 | 1 | 1 |
| unlink | 16 | 2 | 0 |
| rename in a directory | 28 | 2 | 0 |
| readdir of 100 entries, all batches | 28 | 0 | 0 |
| readdir of 1,000 entries, all batches | 197 | 0 | 0 |
| create in a directory of 1,000, first | 759 | 3 | 0 |
| create in it again | 572 | 3 | 1 |

A walk costs about three reads a component (a cold stat at depth 200 is held under 3 * 200 + 20 reads by a test). A listing reads each entry's attribute from the iterator, so it grows with the entries and no longer with the place of an entry in the directory. Create in a large directory stays dear: the first create counts the entries of the directory (a scan of its pairs, which the service keeps for 8 directories), and every create pays the lookup of littlefs itself, which reads the pairs of the directory from the start until it finds the place of the name. A pair of metadata blocks that fills is compacted, which costs a walk of the directory's pairs every second time.

**The POSIX layer.** A POSIX program reaches the volume through `/data` (the feature `data` of the layer, which `libc.so` has), with SESSION at the first call and BIND after an `exec`; a descriptor, the current directory and a pass of a socket are descriptions of the service. A directory description that holds only search (opened with no access bits, which `chdir`, `O_SEARCH` and the current directory use) keeps a slot of littlefs for as long as it is open; the volume has 16 directory slots (and 24 for files), and the service answers TABLE_FULL when they are used up.

## The package service

`services/pkgd` (the service `pkgd`) keeps the packages of a running system on the disk and attaches
them to the RAM file service as layers; `proto/pkg` (MIT) is its protocol. The service starts from
the disk, receives packages, and changes the store with the methods INSTALL_BEGIN, FEED,
INSTALL_COMMIT, INSTALL_CANCEL, REMOVE, SETTINGS_SET, SERIAL_SET, REVOKED_SET and WORLD_SET.

**Two threads.** The main thread (level 32) is the loop of a service and answers its clients in
steps of a few thousand ticks: the reads (LIST, INFO, SETTINGS_GET, SERIAL, STATUS), CLONE and
BUFFER, the copy of 16 KiB that a FEED brings, and the start and the result (TAKE) of each change
of the store, which is a long operation. The worker thread (at the level of the ordinary programs, lent the level of the request whose job it does, up to 30; round robin) takes everything
long: it reads the store through the disk service, creates and maps the object of each package,
hashes it as the bytes arrive (SHA-256 in software takes some 690,000 ticks for 16 KiB under `-icount`, so no step
could hold a portion), checks the signature and attaches the object as a layer, and runs the
transactions below. STATUS says `starting` until the worker has read the disk; LIST and INFO show
the packages it has published meanwhile. The main thread gives the worker one job at a time (a
cell with the arguments, a state, a code and a value, and a notification each way). The worker
changes the table, the entries and the blobs the main thread reads only inside a change of the
state (a sequence count that is odd meanwhile), and a read that meets a change, on one CPU or on two, gets `BUSY`. The service never restarts: its layers stay in the
file service when it ends.

**The store.** The whole disk, in blocks of 4 KiB. Blocks 0 and 1 are the two copies of the
superblock (`STAFSTOR`, version 1, the generation, where the table is and its SHA-256, and the
SHA-256 of the superblock itself). The table (`STAFTBL1`, 20,480 bytes, five blocks) has 66 records
of 256 bytes (64 places of packages, one of the settings blob, one of the list of revocations) and
16 repositories with their serials; each record names an extent of the disk, the SHA-256 of its
file, the name and the version. The table is written whole into a free extent, then a superblock
with the next generation goes into the copy that holds the lower one, each followed by a flush;
at a start the good copy with the higher generation wins, so the store is the whole old state or
the whole new one, and the free space is the disk less the extents of the table found. Both
superblocks zero: the service formats the disk (`pkgd: store formatted`); neither good and the disk
not zero: `pkgd: store damaged, no package from the disk`.

**At a start** the worker reads the settings blob and attaches the layer it makes (`/etc`,
`/etc/pkg`, `/etc/pkg/keys`, `repositories`, `keys/<name>.pub`, mode 0644 for the files, as the
file service wants the directory above each entry listed), reads the list of revocations (text,
then the block of a root's signature) and then each package: object created, bytes read four cells
in flight and hashed, the SHA-256 of the file against the table's, `Package::parse`, name, version
and series against the record, the signature against the trust of its repository (the roots of
the build for `stafeto`; for a repository of the owner only the key of his `keys/<repository>.pub`)
and the list, then the attach. A package that fails gets a line (`pkgd: broken: bad signature,
skipped`) and the service goes on. The roots of a development build come from the file named in
`STAFETO_PKG_ROOTS` (xtask gives the root of `target/keys`); otherwise they are
`pkgfmt::OFFICIAL_ROOTS`.

**Changing the store.** Every method that changes it (INSTALL_BEGIN, REMOVE, SETTINGS_SET,
SERIAL_SET, REVOKED_SET) brings a copy of the identity session of the calling process; the service
has the process service vouch for it (`Vouch`, over a notary session it asks `init` for at the
first use) and refuses with `NOT_ALLOWED` unless the effective user is 0, or when the session is
missing or refused. The calls that follow an INSTALL_BEGIN (FEED, INSTALL_COMMIT, INSTALL_CANCEL)
belong to the session that began it and do not ask again. The reply is `DAMAGED` for a damaged
store and `NO_FLUSH` for a disk that cannot flush, and `BUSY` while another session holds the store
or the worker has a job.

*Receiving a package.* INSTALL_BEGIN gives the record of the index (name, version, size, SHA-256),
the repository (which the table must know: the official one always, the others once SERIAL_SET
gave them a place) and the flag for the world. The worker takes the first free place of the table,
the first free extent of the disk that clears the table, the extents of the group so far and the
next table, and creates and maps an object of the size. The long operation ends with the number of
the receipt. FEED names a cell of the client's buffer and a length; the main thread copies the
bytes into the object after those that came and counts them, and the worker hashes the object (in
portions of 16 KiB, taking the SHA-256 of the covered part at the page where it ends, whatever the
sizes of the pieces) and writes whole blocks to the extent. A FEED past the size is `TOO_LONG` and
the receipt goes. INSTALL_COMMIT waits for all of it, then checks, in the order of the codes: the
SHA-256 of the file against the index (`BAD_HASH`), the layout, the name and the version
(`BAD_PACKAGE`), the series (`WRONG_SERIES`), the signature against the trust of the repository and
the list of revocations (`UNTRUSTED_KEY`, `REVOKED`, `BAD_SIGNATURE`) and the SHA-256 of each file
against the manifest (`BAD_MANIFEST`; the check of a start from the disk leaves this one out, the
signature covers the manifest and the bytes). Without the flag "end of the group" the package is
flushed and waits; with it the group becomes the state. A refusal drops the whole group: the
objects close and the extents are free, since only the table holds an extent.

*The transaction* (`commit::transact`, one plan for all kinds): the data are flushed (F1); the
next table goes into a free extent and is flushed (F2); then, for an installation or new
settings, the layers of the replaced packages detach and the new ones attach (a refusal of the
file service, `CONFLICT` with the number of the entry, undoes them in reverse order and brings the
detached ones back, and the old state is still the store's, with nothing to write over); then the
superblock goes into the copy that holds the lower generation and is flushed (F3); a failed write
of it takes the layers back and answers `IO`. A removal and a list of revocations write the
superblock before they detach, since the bytes of the packages are in memory and the disk no
longer matters to them. A serial and the flag "world" change the table alone. `WORLD_SET` (17,
UID 0) says whether a package of the disk is in the world or only a dependency, so a package that
stands as a dependency and is then asked for need not be received again; it answers `NOT_FOUND`
for an unknown name and `IN_IMAGE` for a package of the image, and changes nothing when the flag
is the one the package has. `SERIAL_SET` below the held number is
`ROLLBACK`, equal changes nothing; a list of revocations below the held serial is `ROLLBACK`, one
without a root's signature `BAD_SIGNATURE`; REMOVE answers `IN_IMAGE`, `NOT_FOUND` or
`NEEDED_BY`; SETTINGS_SET answers `INVALID` for a blob that breaks the rules (`proto/pkg`, the
blob; `settings.rs`), and the blob is the truth about the keys of the owner's repositories whether
its layer attached or not. SETTINGS_GET carries the generation of the store in each reply, and a
client that reads a blob of several parts starts again when it changes.

*Crash points.* A build with the feature `crash` and `STAFETO_PKGD_CRASH_AT=N` stops for good at
the point `N` of `commit::Point` after the line `pkgd: crash point N <name>`: `begin`, `data`,
`data-flushed`, `table-part`, `table-flushed`, `attached`, `super-torn` (the write of the superblock
is torn inside its first sector: 64 bytes of it reach the disk, which its checksum refuses),
`super-written`, `committed`, `remove-table`, `remove-committed`, `settings-table`, `format-table`.
The same plan runs in the host tests over a model of the disk that loses what was not flushed
(all, none, or any subset of the pending writes, and a write of the superblock torn at 512
bytes), with a crash after every write and every flush of every kind of transaction: the store at
the next start is the whole old state or the whole new one, the data of the new one are whole,
and the free space is the disk less the extents of the table found.

**Running it.** `cargo xtask store-probe` writes a store on the host with the service's own writer
(`pkgd::host`, feature `host`): `hello`, whose program exits with 42, a copy `broken` with a byte
changed after the signing, `revoked` (signed by a second development release key, which the list
names), the settings with the repository `games` and its key, and the list. The service must attach
`hello` and the settings and skip the other two; the probe (`tests/store-probe`) looks at the
answers and at the tree, and runs the program. A second run on a disk of zeros checks the format.
`cargo xtask store-probe steps` adds `big` (16 MiB) and `wide` (1,000 files in a directory) and measures the steps
under `-icount`: no step of the package service, the disk service or the file service's layer calls
passes 18,369 ticks while the worker creates, maps, hashes and attaches.

The full scenario runs on a disk of zeros (the image holds the packages and the blobs under
`/test/packages/`, with an index the probe reads): `hello`, signed by the development key, is
installed, attached and run; each refusal (`BAD_SIGNATURE`, `UNTRUSTED_KEY`, `WRONG_SERIES`,
`BAD_MANIFEST`, `CONFLICT`, `BAD_HASH`, `TOO_LONG`, `NO_MEMORY` for a size of 70 MiB, `NO_SPACE`
for 600 MiB, `INVALID` for an unknown repository) leaves the status and the list as they were;
INSTALL_CANCEL frees the store; a process whose effective user is 1000, or that sends no identity
session, is `NOT_ALLOWED`; a group of `big` and `wide` shows nothing before its end; the settings
of `games` and then of `games2` (a blob of two cells) replace the layer; the serial and the list of
revocations never go back and the list detaches the package of the revoked key; REMOVE gives the
space back. Then the machine starts again on the same disk file and the probe finds the packages,
the settings and the serial in place. `cargo xtask store-crash [N]` builds the service for each
crash point (or for point `N`), kills the machine on the line, starts it again on the same disk and
compares the store with the state before or after the change (point 8 allows either; point 13
checks that the disk is formatted again). `cargo xtask store-probe doom` installs Doom from
`target/pkg` (`cargo xtask pkg-build freedoom doomgeneric`) as a group and prints the memory the
service holds. The service starts with Doom on the disk (read, hashed, checked and attached, from its first
instruction to READY) in 522 ms under QEMU's emulation and 103 ms under HVF (`cargo xtask store-probe doom
[--hvf]`), against the 30 s the launcher waits. The jobs of the CI are `store-probe` (the disk, the empty
disk, the full scenario and `deaf`), `store-probe steps` and `store-crash`.

**The wait for the disk.** The worker waits for the notification of the disk service at most 10 s for a
request and asks again every 50 ms. When an ask made after the 10 s finds no answer
(`pkgd: the disk service did not answer in time`), the disk is dead for this run of `pkgd`, the job that waits ends with `IO` and drops its
group, and every later request that needs the disk is `IO` at once. Such a service is not followed: the machine is restarted.

**A disk service that init started again** (stafeto#1688). A request that the service left unanswered because it ended is sent again to the new
instance on a new connection, by the rules `datafs` has (`lib/blk-follow`): two times at most for one request and with no new try after 15 s (a CONNECT that init holds and the BUFFER call have no deadline, so this bounds no wait), and the
package service prints `pkgd: connected to the disk service again`. The restart is followed once the store is open: a disk service that ends while the package service starts, before it has loaded all the packages, is not followed, and the store is lost for this run. The new instance has to show the same disk: the number of sectors, the
block size, the flags, the name of the device, and the current superblock as it was last flushed. Anything else, a service init no longer
starts, and the limits above end the store for this run: `pkgd: the disk is lost until the machine starts again: <why>`, the job ends with
`IO`, and so does every later one. An installation or a removal that meets the restart goes on and succeeds. A program of an installed
package is started as ever while the disk service is away and after the disk is lost: `pkgd` holds each package in memory and the file
service serves its layer from there, so no start reads the disk. `cargo xtask store-probe reconnect` crashes the disk service before the
first write of an installation, with a write and a flush in it, and with a read of VERIFY_STORE in it; `store-probe reconnect-break` is the
same without the following and must fail, `store-probe other-disk` makes the package service remember another superblock and must end with
the disk lost. STATUS says `no store` (flag 8) once the disk is dead and when the start of the worker failed, and a change is `IO` at its gate; the service says READY in both cases. `cargo xtask store-probe deaf` builds the disk service to go
deaf at the first write of a package's data and `pkgd` with a wait of 3 s: the installation is `IO`
after the deadline, the store is as it was and free, and the next one is `IO` at once. `store-probe no-store` builds the disk service deaf from its first read: the start fails, STATUS says no store and an installation is `IO` at once. The jobs of the
CI add `init-wait` and `pkg-slot` below.

**The buffers.** There are four places. BUFFER may bring the identity session of the process after
the object; the service asks the process service who it is (Vouch), and the superuser's session may
take any place, any other session the two last ones (BUSY when they are in use). Four programs that
are not the superuser's cannot keep `pkg install` from a buffer. The stack of the worker is an
object of its own with no mapping on the page below it: an overflow faults on that page and ends the
process.

**The place in the start area and in the start order.** Every process of the shell has a session with
`pkgd` in the slot `Packages` (number 13 of the 16 slots of the start area, `START_VERSION` 12). A process of an `init` record gets
it by the name `pkgd` (`posix-crt`), a process that the loader starts takes the slot, and a set-ID
program takes the service's own session: the loader sends the offered channel to the root of the
service (VERIFY_SESSION, protocol version 2), which answers with a new CLONE: charged to the caller's
own label when the channel is a live session of the service, to the root (64 at most) for any other
channel, so a forged channel never receives a request or makes the program believe false answers, and a
caller that keeps a copy of its session shares no receipt, group lock or buffer with the program. Any
error of the verification (the root is not registered, the table of the service is full) leaves the
slot empty, and the program runs with no package session. The root is the label `ROOT` of the service's channel, which `pkgd`
registers with the process service (the notary mark `PKG`, root `ROOT_PKG`); a set-ID start while no root
is registered runs with no package session. Every start that has a package session asks the process
service for the root once more (LoaderRoot), also with no set-ID: a spawn of a program that returns at
once takes 4.40 ms with the session and 4.26 ms without it under QEMU's emulation (about 125 µs, 3 %, the
CLONE of the parent included). `fork` and a spawn give the child a CLONE of the session (one request, 68 µs under
QEMU's emulation: 2.127 ms against 2.098 ms for the call of fork with and without it, 1.4 %), `exec`
moves it. A process that is not the superuser's has the session and is `NOT_ALLOWED` for the methods
that change the store (the service asks the process service, with the identity session the request
brings). `cargo xtask pkg-slot` runs a C probe of all of it on the image of the store probe.

A record of the table of `init` may wait for services: `waits: &[Wait { service, deadline_ms }]`,
two at most, each a service that waits for nothing itself (`services/init/src/waits.rs`, with host
tests of the graph). The record does not start until each service has sent READY (the method 12 of
`proto/init`, from the instance of a service that registered), or the longest deadline has passed
(`init: pkgd not ready after 30 s`, and the record starts all the same), or an instance of a named
service has ended before its READY (`init: pkgd ended before ready`). A record that fails stands at its
gate again for its next start. `pkgd` says READY when its start is over (the disk read, the packages
checked, the layers attached, also when the store is damaged or absent), and the launcher of the base
and the full image waits for it 30 s: the shell starts after the layers are in place, in 0.2 s of the
boot under QEMU's emulation. The base table is 14 of 16 records with `blk` and `pkgd`; the 16,896
pages of the service come out of the pool of the process service, which has fourteen quotas of a
command (init has 17,503 pages free on the base image after the services started, 137,537 on the
full image on 1 GiB). `cargo xtask init-wait` runs the three ways to start a waiting record: after
READY, at the deadline (a service built never to say it), and when the service ends.

## The package tool

`/bin/pkg` is a program of the base and the full image (`apps/pkg`, Rust over the POSIX layer). It
asks the package service through the session the start gives every process, and downloads with
`/bin/curl` as a child. What it decides is a library that `cargo test -p pkg` tests on the host
(`config`, `fetch`, `verify`, `resolve`, `output`, `faults`); the program makes the calls and
prints. Output goes to descriptor 1 and the lines of refusals (`pkg: <name>: <reason>`) to
descriptor 2, so `pkg list | wc -l` and redirections work. Exit codes: 0 for success (also when
there is nothing to do), 1 for a refused operation, 2 for a command line that is not one.

Commands: `pkg install <name>...`, `remove <name>...`, `upgrade [<name>...]`, `update`,
`list [--all]`, `info <name>`, `search <word>`, `repo add|remove|list|save` and `check [--verify]`. `install`,
`remove`, `upgrade`, `update` and the `repo` commands that change the settings need the superuser: `pkg` checks it before
the first download, so a process that is not the superuser downloads nothing, and the service
checks it again for every request that changes the store.

Repositories. `/etc/pkg/official` holds one line, `stafeto <https address>`, the official
repository of the series (the image of the probe names its mirror). The roots the build trusts are
baked into `pkg` and `pkgd` alike (`STAFETO_PKG_ROOTS` in a development build, the official roots
otherwise); `/etc/pkg/keys/stafeto.pub` shows them to people, and `pkg check` says when the file is
not the roots of the build. The owner's repositories are the lines `<name> <https address>` of
`repositories` in the settings layer of the service, each with its key `keys/<name>.pub`, trusted
for that repository alone.

**Offline verification.** `pkg check` reports the current state. `pkg check --verify`
requires UID 0 and asks the worker of `pkgd` to read every package extent in the current store
table again, including records skipped at startup. It prints the image count
separately: the boot image has its own check and its packages have no store
extents. Each disk record gets one line, with its name or slot and the result.
Exit 0 means all passed, 3 means damage or a trust refusal, 1 means the check
could not finish (no store, an unreadable or invalid stored revocation list,
an I/O or memory error, or insufficient privileges), and 2 means bad usage.
An incomplete check takes precedence over a bad record.
The service validates the revocation list when it loads it; the check uses that
copy and does not read the list from the disk again.

At every start the service checks the archive hash, package identity, series,
signature and revocation before attaching a disk package. The explicit check
also hashes each file against the signed manifest. The worker uses the same
bounded disk reads as startup. For an attached package it compares every
disk chunk with the read-only package object and checks the matching bytes.
For a skipped record it reads one temporary archive at a time.
The request loop keeps serving reads while the worker runs. The check leaves
the attached layers alone. Files edited in the writable upper layer belong
to the user and count as user edits.

An installed package needs neither a fresh index nor a network connection.
The signature check uses the times in the signed data. Later expiry of an
index or signing certificate leaves the installed archive valid. The worker
uses the current local keys and revocations; newly published revocations
can only reach an offline machine when its local data is updated.

An index. For each repository in order `pkg` downloads the revocation list (the official one),
the index and its signature, and accepts the index when: the list is signed by a root and
the service takes it (a list older than the accepted one is a rollback); the signature is of a
key the repository trusts, signed inside the term of its certificate and not revoked by the list;
the header names this repository, this series and `aarch64`; the clock is before `expires`
(strictly) and not more than 600 seconds behind the time the index was signed (a clock that
started from its default would make an expired index look good); and the serial is not below the
one the service holds. A higher serial is given to the service (SERIAL_SET) before any package is
received, so a repository that goes back is refused even if it is the first thing `pkg` asks
after a restart. The accepted index and signature are kept in `/var/cache/pkg/<name>/` for
`search`, `info` and `list --all`, which check the signature and the header again against the trust of the repository (the revocation list is not applied to the cache, which only shows and never installs); the cache goes with a restart.

Refused repositories. When any repository is refused (signature, header, term, clock, serial or network), `install` prints the line of the refusal and ends with 1 without deciding any name, so a damaged answer of one repository cannot put the package of another in its place; `update` does the same for the rest, and `list --all`, `info` and `search` work over the good repositories and end with 1. The version field of INSTALL_BEGIN is the `version` of the package's `meta`, with no release: the SHA-256 of the index ties the bytes to the record.

Names. A name is closed by an installed package of that name or that provides it. Else the
repositories are asked in their order, the official one first: the first that closes the name decides
it, by a package of that name or else by the one package that provides it (several are an error
that names them), and the same holds for the dependencies. So a repository of the owner cannot
take a name the official one gives. The packages to receive are the requested one and the dependencies that
are not installed, dependencies first, at most four: they are one group of the service, all
installed or none. There are no versions in a series, so a package that is installed with another
SHA-256 than the index has stays as it is.

Downloading. `curl` runs as
`curl -q -fsSLg --proto =https --proto-redir =https --tlsv1.2 --cacert <the file of the package
ca-bundle> --max-filesize <size> --max-redirs 5 --connect-timeout 30 --speed-limit 1 --speed-time 60
-o - --url <address>` (`-g`: no globbing of `{}` and `[]`) with an empty environment but for the proxy variables: `-q` first, so no
`.curlrc` can add `-k`. The size is the package's from the index (1 MiB for an index). `pkg` reads
its output from a pipe into the cells of the buffer it shares with the service and sends a FEED for
each full cell, counting the bytes itself: more than the size stops curl and cancels the group,
fewer after a clean end is refused, and the service refuses the same again (`TOO_LONG`). `curl` is
waited for on every path. The words for the ends of curl are in `fetch::meaning`; a certificate
that is not trusted names the clock, since a wrong clock fails a certificate before it fails an
index. A session that ends (the process, or `SIGKILL`) makes the service drop the open group, so
an installation that is cut short leaves nothing half done.

Removing. `pkg remove <name>...` takes the named packages and every package of the disk that the
world which stays no longer needs. The world is the packages not marked as dependencies, less the
named ones, and what it needs is the closure of the `depends` of its packages (a name is closed by
a package of that name or that provides it). A named package that the world which stays needs is
refused with the name of the package that needs it (`pkg: freedoom: needed by doomgeneric`), and
nothing changes. A package of the image is `part of the image`. The packages go in as few REMOVE
requests as the service takes (eight names), the ones that need others first, so that every
state between two requests is one the service accepts. The line is
`removed doomgeneric e257a095-1, freedoom 0.13.0-1 (no longer needed)`.

The world. A package asked for is marked as of the world, one that came for another package as a
dependency. `pkg install freedoom` while `freedoom` stands as a dependency marks it with WORLD_SET
and downloads nothing (`freedoom 0.13.0-1: now installed by request`); a later `pkg remove doom`
leaves it.

Upgrading. `pkg upgrade [<name>...]` refreshes the indexes, then for each package of the disk (or
the named ones) looks for the record of the repository it was installed from. A record with another
SHA-256 replaces the package, with the world flag the old one had, in one group with the new
dependencies it needs; the same SHA-256 changes nothing and downloads nothing; a package its
repository's index no longer has is kept with a line; a package of the image is never touched. A
package flagged as revoked is replaced by another build and refused when there is none. After the
replacements the dependencies nothing needs any more are removed. A refused repository refuses the
whole command, as for `install`. Without anything to do it prints `nothing to upgrade`.

Repositories of the owner. `pkg repo add <name> <https address> <key file>` (superuser) trusts the
key in the file, which the owner got by a channel of his own, for the repository `<name>` alone, and
prints `games: key games-2026 SHA256:<fingerprint>, trusted for games only` so that he can compare
the fingerprint with the publisher's. The key is never taken from the repository. The name is
1 to 31 characters of `a-z`, `0-9` and `-`, is not `stafeto`, and there are fifteen at most. `pkg repo
remove <name>` takes the line and the key away. Both are refused while a package installed from that
repository stands (`pkg: games: hello-games is installed from it; pkg remove it first`): after a
restart the service would check that package by the new key or by none and skip it. `pkg repo save`
holds the same rule for the files, and so does the service for any client: a SETTINGS_SET whose blob
drops the line of such a repository, disables it or changes its key is refused (`NEEDED_BY`). The
fingerprint is `SHA256:` and the base64 of the SHA-256 of the 32 bytes of the key, without the `=`.
It has the shape of an OpenSSH fingerprint but is the hash of the raw key, so `ssh-keygen -lf`
gives another number; a publisher computes it from the DER of the public key with
`openssl pkey -pubin -outform DER < key.pem | tail -c 32 | openssl dgst -sha256 -binary | base64`.
`pkg repo list`
shows the repositories with the fingerprints. All of it is one SETTINGS_SET of the blob the service
holds, built by `pkg::settings` by the rules of the service, so what is sent is accepted.
`/etc/pkg/repositories` and `/etc/pkg/keys/*.pub` are the settings layer, read-only; an edit lands in
a copy in memory until the next boot. Every command but `repo save` compares those files with the
saved blob and prints `pkg: /etc/pkg differs from the saved settings; pkg repo save keeps it, a
reboot drops it` when they differ; `pkg repo save` checks the files by the same rules (a refusal
names the line) and saves them, and `pkg check` ends with 1 while they differ.

A long operation of the service is asked with TAKE until it is ready, the pause growing from 2 ms
to 64 ms. The accepted `revoked` and its signature are kept beside the index, and the cache is
checked again with that list.

`pkg install doom` on the base image with an empty disk prints

    fetching https://stafeto.github.io/packages/0.3/aarch64/INDEX ... ok (serial 3, signed by stafeto-release-2026)
    installing freedoom 0.13.0-1, doomgeneric e257a095-1 (29.3 MB)
    doomgeneric needs display input
    freedoom 0.13.0-1: 28.8 MB ... ok
    doomgeneric e257a095-1: 0.5 MB ... ok
    installed doomgeneric e257a095-1 (doom), freedoom 0.13.0-1 (dependency)

and every refusal of the service has a line of its own (`faults::line`; a test goes through all 22
codes). `cargo xtask pkg-probe` starts the mirror of the probe, `tools/pkg-mirror.py` (a Python
`http.server` with TLS 1.2 and above and the certificate `host-a` of the probe CA, SAN
`10.0.2.2`), for the length of one run and ends it with the run; it runs the base image with the
mirror as its official repository and the development root as the trust, and walks `check`, `list`
(also through a pipe), `install doom`, the demo of Doom (`timed N gametics`, exit 255), `info`,
`search`, `update` (`serial 2, was 2`) and a second `install doom` that downloads nothing, which
the log of the mirror (one line a response) shows. The port 8443 of the host is the one in the
image, so a probe that finds it taken stops with a line that names it.

`cargo xtask pkg-probe install` is those steps; `cargo xtask pkg-probe` goes on, on three boots
of the machine with the same disk, through the states of the mirror (`xtask/src/pkg_states.rs`):
a non-superuser (`/test/runas 1000 /bin/pkg install hello`, which is refused before the network
is asked), a file with one byte changed and a file longer than its record, an older serial and an
index past its term, a package signed by a key nobody trusts, `app` with its dependency `lib`
(WORLD_SET, the removal that names what needs a package), a second mirror on port 8444 whose
certificate is signed by itself, the repository `games` with its own key (a package of the
official key in it is refused), `pkg upgrade` to `hello` 2.0 without a download of Doom, an index
of the official repository signed by the key of `games`, then the restart with the settings and the
packages in place, `pkg remove doom` (both packages and their notices gone), and a last boot that
has only `hello` and the image, where the state `absolute` follows: the index holds full
addresses in `file` (the second directory `/store/v0.0.0-aarch64/` of the mirror), one of them
answers 302 to a third address (`--redirects` of the mirror), and `pkg install doom` puts Doom in
again. After each refusal `pkg check` and `pkg list` say the same as before.

### The command `layer` beside `pkg`

`/bin/layer` (`apps/layer`) is in every image that has `/bin/pkg`, and it is built, started and checked the same way: a Rust program over the POSIX layer that is started from its file (stack 0 in the image's list, the `PT_GNU_STACK` its build script asks for), whose decisions are a library tested on the host (`cargo test -p layer`) and whose output goes to descriptor 1 and its refusals (`layer: <command>: <CODE>: <reason>`) to descriptor 2. It has the same exit codes as `pkg`: 0 for what was asked, 1 for a refusal or a failure (and for a difference that `layer check` found), 2 for a command line that is not one. `layer list` shows the lower set as the line `[packages]` and a line for each package that `pkg list` shows, under the layers of the root. The commands `freeze`, `rollback`, `squash`, `check` and `remove` need the superuser, which `layer` checks before its first request and the service checks again; `list` and `status` are open to every user. The packages are the lower set of the root, which a snapshot, a rollback or a squash does not touch: they change only through `pkg`, and `layer list` shows the lower set as one line with its root. The commands, the lines and the limits of `layer` are in `docs/layers.md`.

## What stays for subproject 5

The release of the official repository, and the sandbox and quotas of an application. Nothing here changes the quotas of the
image.
