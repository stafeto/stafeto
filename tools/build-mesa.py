#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""Build Mesa's EGL and OpenGL ES 2.0/3.x over its softpipe driver for
programs written in C (`cargo xtask mesa`): one static archive for
aarch64-linux-gnu against the sysroot of relibc (target/relibc/sysroot,
`cargo xtask relibc`) and the C++ runtime of tools/build-libcxx.py
(target/libcxx), from the pinned source archive of the release.

The archive is the source of packages/mesa.toml (Mesa 26.3.1); libdrm, which
Mesa's EGL includes unconditionally, is the release the wrap of Mesa names
(subprojects/libdrm.wrap, 2.4.133). Both are fetched into target/mesa-src/ with
their SHA-256 checked, libdrm is handed to meson through its package cache, and
meson is told never to download anything itself. The Mesa tree is unpacked to
target/mesa/src, the patches of ports/mesa/patches are applied in order, and
meson and ninja build it.
meson, ninja, flex and bison come from the host (Homebrew), and the Python
that runs Mesa's generators needs Mako, MarkupSafe and PyYAML: a venv in
target/mesa/venv, made with `pip install --require-hashes --no-deps
--only-binary :all:` from tools/mesa-requirements.txt (the hashes of the wheels
of Mako, MarkupSafe, PyYAML and packaging), and from
tools/mesa-requirements-meson.txt when the host's meson is older than 1.5.

What the build is (the decisions that belong to stafeto, plan G8 section 4):

  - the cross file says `system = 'linux'`: the programs are built for
    aarch64-linux-gnu and relibc's headers test `__linux__`, and meson's own
    list of systems that have KMS and DRM, which Mesa's EGL requires, knows
    no other name. `-D__stafeto__=1` is what tells Mesa the system: the patch
    of src/util/detect_os.h makes it a POSIX system that is no Linux, and the
    others replace the direct tests of `__linux__` of the files the build
    compiles by DETECT_OS_LINUX;
  - Mesa takes its C11 threads from relibc (`with_c11_threads`), and its
    futex path is off by decision (util/futex.h tests DETECT_OS_STAFETO; the
    sysroot has no <linux/futex.h> either): Mesa waits on the C library's
    mutexes and condition variables;
  - the drivers: softpipe only, no LLVM, no desktop OpenGL (`opengl=false`:
    with it on, libGL and libGLESv2 hold the same names and the link of a
    program fails with duplicates), no GLX, no GBM, no platforms of Mesa's own.
    The platform of EGL for EGL_DEFAULT_DISPLAY is the one of stafeto
    (`platform-stafeto=true`, `egl-native-platform=stafeto`): its sources are
    ports/mesa/stafeto/platform_stafeto.c and swap.c, copied into
    src/egl/drivers/dri2 before meson runs, the windows of the composition
    service as the windows of EGL, drawn by softpipe with no device and no
    LIBGL_ALWAYS_SOFTWARE; the platform surfaceless stays reachable through
    eglGetPlatformDisplay (pbuffers only);
  - C++ in Mesa (the GLSL compiler) is built without exceptions and run-time
    type information, so the runtime it needs is the libc++ of the program;
  - the targets of meson are static libraries and are merged into one
    archive, `lib/libmesa.a`; the headers of Khronos are copied from the
    tree into `include/`, unchanged.

meson probes the C library by linking small programs; the sysroot's libc.a
needs the layer under it, so those probes link a stub archive generated here
from the names of libc.a and libm.a: what the probes find is what relibc
exports, and a name that relibc exports but the layer answers with ENOSYS (or
a thread that is not the caller's with ENOTSUP) still counts as found:
pthread_setaffinity_np, flock, posix_fallocate and dladdr are such names, and
Mesa handles their errors.

The result is target/mesa/: include/ (EGL, GLES2, GLES3, KHR), lib/libmesa.a,
NOTICES (the licence texts of the files the library holds and the headers of
Khronos) and LICENSE (the licence text of the package). `--check` prints the
stamp the build would write and exits; `--cross-file PATH` writes the cross
file of meson and exits.

`--v3d-test` is a second build, beside the archive and never part of it:
Mesa's v3d driver over the lower layer of stafeto
(ports/mesa/stafeto/v3d) with a stub of the graphics processor service, built
for the host (tried on macOS arm64) in target/mesa-v3d and run. It needs no
sysroot; meson, ninja, flex and bison come from the host, zlib and expat from
its SDK. `--break NAME` builds one deliberate break and succeeds when the
test named for it fails; `--update-sample` writes the sample of command lists
(ports/mesa/stafeto/v3d/triangle.clif) anew."""

from hashlib import sha256
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time

import buildlog
import netfetch
import pkgdesc


PACKAGE = pkgdesc.load("mesa")
VERSION = PACKAGE["version"]
SHA256 = PACKAGE["sha256"]
URL = PACKAGE["url"]
LIBDRM_VERSION = "2.4.133"
LIBDRM_SHA256 = "fc68f9d0ba2ea63c9432a299e14fea09fad7a8a66e8039fcd7802ca59f77b4f5"
LIBDRM_URL = f"https://dri.freedesktop.org/libdrm/libdrm-{LIBDRM_VERSION}.tar.xz"
ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "target" / "mesa"
CACHE = ROOT / "target" / "mesa-src"
RELIBC = ROOT / "target" / "relibc" / "sysroot"
LIBCXX = ROOT / "target" / "libcxx"
PORT = ROOT / "ports" / "mesa"
# <stafeto/window.h>, which the platform of stafeto includes.
WINDOW_INCLUDE = ROOT / "lib" / "posix-crt" / "window"
# The files of ports/mesa/stafeto that the build copies into the tree of Mesa,
# and where (the platform of stafeto and the arithmetic of its swaps).
PLATFORM_FILES = ["platform_stafeto.c", "swap.c", "swap.h"]
PLATFORM_DIR = Path("src") / "egl" / "drivers" / "dri2"
# The functions of the window library (<stafeto/window.h>) the platform calls:
# the program links them (the feature `window` of posix-crt), so the archive
# leaves them undefined.
WINDOW_LIBRARY = {"stafeto_window_info", "stafeto_window_post", "stafeto_window_wait_free"}
# The build of `--v3d-test`: its directory, the files of ports/mesa/stafeto/v3d
# and where they go in the tree of Mesa (v3d_fence.c replaces Mesa's
# own), its options, and each deliberate break with the test that catches it.
V3D_WORK = ROOT / "target" / "mesa-v3d"
V3D_PORT = PORT / "stafeto" / "v3d"
V3D_DRIVER = Path("src") / "gallium" / "drivers" / "v3d"
V3D_FILES = {
    **{name: V3D_DRIVER / "stafeto" / name
       for name in ("meson.build", "stub.c", "stub.h", "test.c", "v3d_stafeto.c",
                    "v3d_stafeto.h", "v3d_stafeto_cache.h", "v3d_stafeto_wire.h")},
    "v3d_fence.c": V3D_DRIVER / "v3d_fence.c",
    "v3d_stafeto_drm.h": Path("src") / "broadcom" / "common" / "v3d_stafeto_drm.h",
}
V3D_BREAK_HEADER = Path("src") / "broadcom" / "common" / "v3d_stafeto_break.h"
V3D_OPTIONS = {
    "buildtype": "debugoptimized",
    "wrap_mode": "nodownload",
    "gallium-drivers": "v3d",
    "vulkan-drivers": "",
    "platforms": "",
    "egl": "disabled",
    "gles1": "disabled",
    "gles2": "disabled",
    "opengl": "true",
    "glx": "disabled",
    "gbm": "disabled",
    "glvnd": "disabled",
    "llvm": "disabled",
    "shader-cache": "disabled",
    "expat": "enabled",
    "zlib": "enabled",
    "zstd": "disabled",
    "xmlconfig": "disabled",
    "valgrind": "disabled",
    "libunwind": "disabled",
    "video-codecs": "",
    "tools": "",
    "build-tests": "false",
}
V3D_BREAKS = {
    "wait_error": "wait_with_a_time_limit",
    "full_refused": "full_queue_waits",
    "pool_munmap": "pool_stays_mapped",
    "early_reuse": "reset_keeps_ranges",
    "no_clean": "caches_before_the_job",
    "dirty_dies": "reused_range_is_cleaned",
    "clean_whole_bo": "a_job_cleans_ranges",
    "no_unmap": "uploads_are_seen",
    "tile_unmarked": "tiled_stores_are_seen",
    "no_invalidate": "results_are_read_back",
    "query_slots": "query_counts_survive",
    "civac_all_writes": "only_what_the_gpu_wrote_is_read_anew",
    "per_pixel": "only_what_the_gpu_wrote_is_read_anew",
    "device_not_dead": "device_error_is_a_dead_service",
    "replies_unchecked": "spoiled_replies_end_the_service",
    "refusal_repeated": "lost_frames_and_a_refused_pool",
    "lost_is_guilty": "lost_frames_and_a_refused_pool",
    "lost_unread": "lost_frames_and_a_refused_pool",
    "marks_before_copy": "a_copy_marks_after_it_wrote",
    "state_unchecked": "more_lost_than_reset_is_refused",
}
V3D_TEST = V3D_DRIVER.relative_to("src") / "stafeto" / "v3d_stafeto_test"
# The Python packages the generators of Mesa import, and meson for a host
# whose own is older than MESON_MINIMUM: requirements files with the hashes of
# the wheels (the versions are in them and in the stamp).
REQUIREMENTS = ROOT / "tools" / "mesa-requirements.txt"
REQUIREMENTS_MESON = ROOT / "tools" / "mesa-requirements-meson.txt"
MESON_MINIMUM = (1, 5, 0)
# The options of the build, in the form meson takes them (meson.options of
# Mesa 26.3.1).
OPTIONS = {
    "buildtype": "release",
    "b_ndebug": "true",
    "b_lto": "false",
    "default_library": "static",
    "b_staticpic": "false",
    "wrap_mode": "nodownload",
    "cpp_eh": "none",
    "cpp_rtti": "false",
    "c_std": "gnu11",
    "gallium-drivers": "softpipe",
    "vulkan-drivers": "",
    "platforms": "",
    "platform-stafeto": "true",
    "egl-native-platform": "stafeto",
    "egl": "enabled",
    "gles1": "disabled",
    "gles2": "enabled",
    "opengl": "false",
    "glx": "disabled",
    "gbm": "disabled",
    "glvnd": "disabled",
    "llvm": "disabled",
    "shader-cache": "disabled",
    "expat": "disabled",
    "zlib": "disabled",
    "zstd": "disabled",
    "xmlconfig": "disabled",
    "valgrind": "disabled",
    "libunwind": "disabled",
    "lmsensors": "disabled",
    "gallium-va": "disabled",
    "gallium-rusticl": "false",
    "video-codecs": "",
    "tools": "",
    "build-tests": "false",
    "allow-fallback-for": "libdrm",
}
# The options the archive depends on (check_options).
REQUIRED = {
    "opengl": "false",
    "gles2": "enabled",
    "egl": "enabled",
    "gallium-drivers": "softpipe",
    "llvm": "disabled",
    "shader-cache": "disabled",
    "glvnd": "disabled",
    "platforms": "",
    "platform-stafeto": "true",
    "egl-native-platform": "stafeto",
    "default_library": "static",
    "cpp_eh": "none",
    "cpp_rtti": "false",
}
# What the options of libdrm leave on: nothing but its core.
LIBDRM_OPTIONS = {"auto_features": "disabled", "tests": "false", "install-test-programs": "false"}
# Cortex-A53 erratum 835769 (the PinePhone's A64), as the other objects; no
# outlined atomics (libgcc's helpers are not in the sysroot).
TARGET_FLAGS = ["-mfix-cortex-a53-835769", "-mno-outline-atomics", "-fno-pic",
                "-fasynchronous-unwind-tables"]
# The static libraries of the build tree that make the archive: what meson
# links into libgallium (the driver, the state tracker, the GLSL compiler,
# NIR, the winsys, the utilities), the two libraries of the API (libEGL.a,
# libGLESv2.a) and libdrm's core. libdri.a is not listed: libgallium holds its
# objects (link_whole), and the same objects twice would define every name
# twice. A library missing from this list shows as a name left undefined at
# the end of the build.
ARCHIVES = [
    "src/egl/libEGL.a",
    "src/mesa/glapi/es2api/libGLESv2.a",
    "src/gallium/targets/dri/libgallium-26.3.1.a",
    "src/c11/impl/libmesa_util_c11.a",
    "src/compiler/glsl/glcpp/libglcpp.a",
    "src/compiler/glsl/libglsl.a",
    "src/compiler/libcompiler.a",
    "src/compiler/nir/libnir.a",
    "src/compiler/spirv/libvtn.a",
    "src/gallium/auxiliary/libgallium.a",
    "src/gallium/auxiliary/libgalliumvl.a",
    "src/gallium/auxiliary/pipe-loader/libpipe_loader_static.a",
    "src/gallium/drivers/softpipe/libsoftpipe.a",
    "src/gallium/winsys/sw/dri/libswdri.a",
    "src/gallium/winsys/sw/kms-dri/libswkmsdri.a",
    "src/gallium/winsys/sw/null/libws_null.a",
    "src/gallium/winsys/sw/wrapper/libwsw.a",
    "src/loader/libloader.a",
    "src/mesa/glapi/shared-glapi/libglapi.a",
    "src/mesa/libmesa.a",
    "src/util/blake3/libblake3.a",
    "src/util/libmesa_util.a",
    "src/util/libmesa_util_simd.a",
    "src/util/libxmlconfig.a",
    f"subprojects/libdrm-{LIBDRM_VERSION}/libdrm.a",
]
# The other static libraries the build tree holds, which the archive leaves
# out on purpose: libgallium holds the objects of libdri (link_whole). Any other
# library the build makes is a refusal. libglapi_bridge.a is the entry points
# of desktop OpenGL, which define the names of libGLESv2 a second time: it is
# in the tree whatever the options say and is not built unless something asks
# for it, so it is named here, and the options that would ask are checked as
# meson configured them (configured_differences).
EXCLUDED = {"libdri.a", "libglapi_bridge.a"}
# What of the tree is copied to `include/`.
HEADER_DIRS = ["EGL", "GLES2", "GLES3", "KHR"]
# The licence texts of Mesa's tree that the library holds (licenses/): the
# other files of the tree (GPL, SGI Free B) belong to code the build leaves out.
LICENCE_TEXTS = ["MIT", "Apache-2.0", "BSL-1.0"]
# Files of the library whose terms are not the MIT text of the rest, with the
# licence of each; the build copies the licence heading of each into NOTICES.
NOTICE_FILES = [
    ("Berkeley SoftFloat, BSD-3-Clause", "src/util/softfloat.c"),
    ("xxHash, BSD-2-Clause", "src/util/xxhash.h"),
    ("loader helper of Keith Packard and others, HPND-sell-variant", "src/loader/loader_dri_helper.c"),
    ("BLAKE3, CC0-1.0 OR Apache-2.0 (taken as Apache-2.0)", "src/util/blake3/README"),
    ("C11 threads header, BSL-1.0", "src/c11/threads.h"),
    ("SPIR-V header of Khronos, MIT", "src/compiler/spirv/spirv.h"),
    ("EGL header of Khronos, Apache-2.0", "include/EGL/egl.h"),
    ("EGL platform header of Khronos, Apache-2.0", "include/EGL/eglplatform.h"),
    ("EGL extensions header of Khronos, Apache-2.0", "include/EGL/eglext.h"),
    ("EGL extensions of Mesa, MIT", "include/EGL/eglmesaext.h"),
    ("OpenGL ES 2.0 header of Khronos, MIT", "include/GLES2/gl2.h"),
    ("OpenGL ES 2.0 platform header of Khronos, Apache-2.0", "include/GLES2/gl2platform.h"),
    ("OpenGL ES 3.0 platform header of Khronos, Apache-2.0", "include/GLES3/gl3platform.h"),
    ("Khronos platform header, MIT", "include/KHR/khrplatform.h"),
    ("libdrm, MIT", "libdrm/xf86drm.c"),
]
# Public-domain parts of files that are otherwise MIT: the file, the start of
# the passage and what ends it.
PUBLIC_DOMAIN = [
    ("rand_xorshift128plus of Sebastiano Vigna, public domain", "src/util/rand_xor.c",
     "/* Super fast random number generator."),
    ("divide_by_constants_codegen_reference of ridiculous_fish, public domain",
     "src/util/fast_idiv_by_const.c", "/* Imported from:"),
]
# Names the library may leave undefined besides the C library's and the C++
# runtime's: the window library's.
UNDEFINED_OK: set[str] = set(WINDOW_LIBRARY)


def tool(name: str, brew_formula: str | None = None) -> Path:
    override = os.environ.get("STAFETO_C_TOOL_DIR")
    if override and (Path(override) / name).exists():
        return Path(override) / name
    if brew_formula:
        path = Path(f"/opt/homebrew/opt/{brew_formula}/bin/{name}")
        if path.exists():
            return path
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"missing {name}; install it (Homebrew: {brew_formula or name})")
    return Path(found).absolute()


def run(log: Path, *args, cwd: Path | None = None, env: dict | None = None) -> None:
    with log.open("a") as out:
        out.write("$ " + " ".join(map(str, args)) + "\n")
        out.flush()
        result = subprocess.run([str(a) for a in args], cwd=cwd, env=env, stdout=out,
                                stderr=subprocess.STDOUT)
    if result.returncode:
        buildlog.report(log, 80)
        raise SystemExit(f"command failed: {' '.join(map(str, args))}")


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def meson_options(options: dict = OPTIONS, libdrm: dict = LIBDRM_OPTIONS) -> list[str]:
    """The `-D` arguments of `meson setup`."""
    args = [f"-D{key}={value}" for key, value in options.items()]
    args += [f"-Dlibdrm:{key}={value}" for key, value in libdrm.items()]
    return args


def quote(items: list[str]) -> str:
    return "[" + ", ".join("'" + item.replace("'", "\\'") + "'" for item in items) + "]"


def cross_file(clang: Path, clangxx: Path, ar: Path, nm: Path, strip: Path, ranlib: Path,
               stub: Path, sysroot: Path = RELIBC, libcxx: Path = LIBCXX, port: Path = PORT,
               window: Path = WINDOW_INCLUDE) -> str:
    """The cross file of meson. The compilers target aarch64-linux-gnu with
    the headers of relibc and, for C++, of libc++; `__stafeto__` is defined
    for both (detect_os.h of Mesa); alloca.h is included in every C file
    because relibc declares `alloca` only there; the link arguments hold the
    stub archive of the C library's names; <stafeto/window.h> is found in
    `window`."""
    target = ["--target=aarch64-linux-gnu", *TARGET_FLAGS]
    common = ["-D__stafeto__=1", "-include", "alloca.h", f"-I{port / 'include'}", f"-I{window}",
              "-nostdlibinc", "-isystem", str(sysroot / "include")]
    cpp = ["-D__stafeto__=1", "-include", "alloca.h", f"-I{port / 'include'}", f"-I{window}",
           "-nostdlibinc", "-nostdinc++", "-isystem", str(libcxx / "include" / "c++" / "v1"),
           "-isystem", str(sysroot / "include")]
    link = ["-fuse-ld=lld", "-static", "-nostdlib", "-nostartfiles", str(stub),
            "-Wl,--entry=main", "-Wl,--no-gc-sections"]
    return f"""[binaries]
c = {quote([str(clang), *target])}
cpp = {quote([str(clangxx), *target])}
ar = '{ar}'
nm = '{nm}'
strip = '{strip}'
ranlib = '{ranlib}'
pkg-config = 'false'

[built-in options]
c_args = {quote(common)}
cpp_args = {quote(cpp)}
c_link_args = {quote(link)}
cpp_link_args = {quote(link)}

[host_machine]
system = 'linux'
cpu_family = 'aarch64'
cpu = 'cortex-a53'
endian = 'little'

[properties]
needs_exe_wrapper = true
"""


def stub_source(names: set[str]) -> str:
    """Assembly for a stub that defines every name once, as a function: the
    link probes of meson then find what the C library exports."""
    lines = [".text"]
    for name in sorted(names):
        lines += [f".globl {name}", f".type {name},%function", f"{name}:", "    ret"]
    return "\n".join(lines) + "\n"


def archive_names(nm: Path, library: Path) -> set[str]:
    out = subprocess.run([str(nm), "--defined-only", "--extern-only", "--format=just-symbols",
                          str(library)], capture_output=True, text=True, check=True).stdout
    return {line for line in out.splitlines() if line and not line.endswith(":")}


def parse_nm(listing: str) -> tuple[set[str], set[str]]:
    """The names defined and the names left undefined in the output of
    `llvm-nm --format=posix` (one line per symbol: name, type, ...); a weak
    undefined name is no requirement and is left out."""
    defined: set[str] = set()
    undefined: set[str] = set()
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) < 2 or line.endswith(":"):
            continue
        if fields[1] in ("w", "v"):
            continue
        (undefined if fields[1] == "U" else defined).add(fields[0])
    return defined, undefined


def strong_duplicates(listing: str) -> dict[str, list[str]]:
    """The names that more than one member of the archive defines with a
    strong symbol, from `llvm-nm --format=posix -A --defined-only
    --extern-only` (one line per symbol: `archive[member]: name type ...`).
    The weak symbols of inline functions and templates are allowed in many
    members; two strong ones make a program's link fail."""
    members: dict[str, list[str]] = {}
    for line in listing.splitlines():
        match = re.match(r"^.*\[(.*)\]: (\S+) (\w) ", line)
        if match is None or match[3] in "WVwvUu":
            continue
        members.setdefault(match[2], []).append(match[1])
    return {name: found for name, found in members.items() if len(found) > 1}


def meson_value(value) -> str:
    """An option of `meson introspect --buildoptions` in the form of the
    command line: booleans in lower case, arrays joined by commas."""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, list):
        return ",".join(map(str, value))
    return str(value)


def configured_differences(buildoptions: list[dict], required: dict = REQUIRED) -> list[str]:
    """The required options whose value in the configured build tree is not
    the required one (the options as meson holds them after it configured the
    tree)."""
    held = {o["name"]: meson_value(o["value"]) for o in buildoptions if "subproject" not in o}
    return [f"{k}={held.get(k)!r} (required {v!r})" for k, v in required.items()
            if held.get(k) != v]


def strong_names(listing: str) -> set[str]:
    """The names defined with a strong symbol in the output of
    `llvm-nm --format=posix --defined-only --extern-only`."""
    names = set()
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) >= 2 and not line.endswith(":") and fields[1] not in ("W", "V", "w", "v", "U", "u"):
            names.add(fields[0])
    return names


def unlisted_archives(found: list[str]) -> list[str]:
    """The static libraries of the build tree (paths below the build
    directory, those of subprojects left out) that neither ARCHIVES nor
    EXCLUDED names: a library the options added, whose names the archive
    would lack or hold twice."""
    listed = set(ARCHIVES)
    return sorted(f for f in found if f not in listed and Path(f).name not in EXCLUDED)


def check_options(options: dict = OPTIONS) -> None:
    """The settings the archive depends on: with desktop OpenGL on, the tree
    also builds libglapi_bridge.a (the entry points of libGL), which defines
    the 358 names libGLESv2.a defines; a shader cache and a driver table
    make Mesa open files and modules this system has none for."""
    for key, value in REQUIRED.items():
        if options.get(key) != value:
            raise SystemExit(f"the option {key} must be {value!r}, it is {options.get(key)!r}")


def strays(undefined: set[str], known: set[str]) -> list[str]:
    """The undefined names that neither the C library, the C++ runtime nor
    UNDEFINED_OK account for."""
    return sorted(undefined - known - UNDEFINED_OK)


def requirements_digest() -> str:
    """The digest of the requirements files: the versions of the Python
    packages and of meson the build runs with are in the stamp through it."""
    return sha256(REQUIREMENTS.read_bytes() + REQUIREMENTS_MESON.read_bytes()).hexdigest()


def stamp_text(script: bytes, port: bytes, relibc_stamp: str, libcxx_stamp: str,
               requirements: str = "") -> str:
    return (f"{VERSION} {SHA256} {LIBDRM_VERSION} {LIBDRM_SHA256} {sha256(script).hexdigest()} "
            f"{sha256(port).hexdigest()} {relibc_stamp} {libcxx_stamp} {requirements}\n")


def port_bytes(port: Path = PORT) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(port.rglob("*")) if p.is_file())


def stamp_of(path: Path, what: str, hint: str) -> str:
    if not path.exists():
        raise SystemExit(f"build {what} first: {hint}")
    return sha256(path.read_bytes()).hexdigest()


def fetch(url: str, digest: str, name: str) -> Path:
    """The archive in the cache, with its SHA-256 checked."""
    return netfetch.download(url, CACHE / name, sha256=digest)


def unpack(archive: Path, destination: Path) -> Path:
    """The archive under `destination`; returns its top directory."""
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:xz") as members:
        top = members.getnames()[0].split("/", 1)[0]
        members.extractall(destination, filter="data")
    return destination / top


def patches(port: Path = PORT) -> list[Path]:
    """The patch files, in the order they are applied (their names start
    with a number)."""
    return sorted((port / "patches").glob("*.patch"))


def apply_patches(source: Path, log: Path, port: Path = PORT) -> None:
    for patch in patches(port):
        run(log, "patch", "-p1", "-N", "--no-backup-if-mismatch", "-s", "-i", patch, cwd=source)


def copy_platform(source: Path, port: Path = PORT) -> None:
    """The sources of the platform of stafeto into the tree (the meson.build
    that the patches change names them)."""
    for name in PLATFORM_FILES:
        shutil.copy(port / "stafeto" / name, source / PLATFORM_DIR / name)


def ensure_venv(files: list[Path], log: Path, work: Path | None = None) -> Path:
    """The bin directory of the venv in target/mesa/venv with exactly what
    the requirements files name, installed by their hashes (made again when
    the files differ from the ones it was made for)."""
    venv = (work or WORK) / "venv"
    record = venv / "requirements.sha256"
    wanted = "\n".join(sha256(f.read_bytes()).hexdigest() for f in files) + "\n"
    if not record.exists() or record.read_text() != wanted:
        shutil.rmtree(venv, ignore_errors=True)
        run(log, sys.executable, "-m", "venv", venv)
        arguments = [arg for f in files for arg in ("-r", f)]
        run(log, venv / "bin" / "python3", "-m", "pip", "install", "--quiet", "--require-hashes",
            "--no-deps", "--only-binary", ":all:", *arguments)
        record.write_text(wanted)
    return venv / "bin"


def host_tools(log: Path) -> tuple[Path, list[Path]]:
    """The meson to run and the directories for the front of the PATH. The
    Python packages always come from the venv, so the versions that built the
    archive are the pinned ones; the host's meson serves when it is new
    enough (meson.build wants 1.5, and Ubuntu 24.04 has 1.3), otherwise the
    venv carries the pinned meson."""
    found = shutil.which("meson")
    meson_ok = False
    if found:
        text = subprocess.run([found, "--version"], capture_output=True, text=True).stdout
        meson_ok = version_tuple(text) >= MESON_MINIMUM
    venv = ensure_venv([REQUIREMENTS] + ([] if meson_ok else [REQUIREMENTS_MESON]), log)
    return (Path(found) if meson_ok else venv / "meson"), [venv]


def mri_script(output: Path, libraries: list[Path]) -> str:
    """The script `llvm-ar -M` reads to make one archive of several: the
    members of each, under their own names."""
    lines = [f"CREATE {output}"] + [f"ADDLIB {library}" for library in libraries]
    return "\n".join(lines + ["SAVE", "END"]) + "\n"


def merge_archives(ar: Path, build: Path, output: Path, log: Path) -> None:
    """One archive of the static libraries of ARCHIVES."""
    libraries = [build / name for name in ARCHIVES]
    missing = [str(p) for p in libraries if not p.exists()]
    if missing:
        raise SystemExit("the build made no " + ", ".join(missing))
    output.unlink(missing_ok=True)
    with log.open("a") as out:
        result = subprocess.run([str(ar), "-M"], input=mri_script(output, libraries),
                                text=True, stdout=out, stderr=subprocess.STDOUT)
    if result.returncode:
        raise SystemExit("llvm-ar could not merge the libraries of Mesa")


def leading_comment(text: str) -> str:
    """The first comment block of a file (`/* ... */`, or the run of `//`
    lines), where its licence is; the include guards a header may open with
    are skipped. A file with no comment in its first 1500 characters is
    returned whole (a README)."""
    start = text.find("/*", 0, 1500)
    if start >= 0:
        return text[start: text.index("*/", start) + 2]
    if text.startswith("//"):
        lines = []
        for line in text.splitlines():
            if not line.startswith("//"):
                break
            lines.append(line)
        return "\n".join(lines)
    return text


def notices(source: Path, libdrm: Path) -> str:
    """The licence texts the package carries: Mesa's licence file and the
    texts of the licences in its tree that the library holds (MIT, Apache-2.0,
    BSL-1.0), then the licence heading of each file whose terms differ from
    MIT, the headers of Khronos and libdrm's."""
    parts = [("Mesa (docs/license.rst)", (source / "docs" / "license.rst").read_text())]
    for name in LICENCE_TEXTS:
        parts.append((f"licenses/{name}", (source / "licenses" / name).read_text(errors="replace")))
    for title, path in NOTICE_FILES:
        base = libdrm if path.startswith("libdrm/") else source
        file = base / path.removeprefix("libdrm/")
        parts.append((f"{title} ({path})", leading_comment(file.read_text(errors="replace"))))
    for title, path, start in PUBLIC_DOMAIN:
        text = (source / path).read_text(errors="replace")
        begin = text.index(start)
        parts.append((f"{title} ({path})", text[begin: text.index("*/", begin) + 2]))
    return "\n\n".join(f"==== {title} ====\n\n{text}\n" for title, text in parts)


def v3d_break_header(name: str | None) -> str:
    """The text of v3d_stafeto_break.h for `--break NAME` (or for none)."""
    if name is None:
        return "/* No deliberate break. */\n"
    if name not in V3D_BREAKS:
        raise SystemExit(f"no break {name}; one of: {' '.join(sorted(V3D_BREAKS))}")
    return f"#define V3D_STAFETO_BREAK_{name.upper()}\n"


def copy_v3d(source: Path, port: Path = V3D_PORT) -> None:
    """The lower layer into the tree of Mesa."""
    for name, place in V3D_FILES.items():
        (source / place).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(port / name, source / place)


def v3d_tree(log: Path) -> Path:
    """The tree of Mesa with the patches and the lower layer, unpacked again
    when the script or the port changed."""
    source = V3D_WORK / "src" / f"mesa-{VERSION}"
    stamp = V3D_WORK / "stamp"
    wanted = stamp_text(Path(__file__).read_bytes(), port_bytes(), "-", "-", requirements_digest())
    if not (stamp.exists() and stamp.read_text() == wanted and source.exists()):
        shutil.rmtree(V3D_WORK / "src", ignore_errors=True)
        shutil.rmtree(V3D_WORK / "build", ignore_errors=True)
        source = unpack(fetch(URL, SHA256, f"mesa-{VERSION}.tar.xz"), V3D_WORK / "src")
        apply_patches(source, log)
        copy_platform(source)
        copy_v3d(source)
        stamp.write_text(wanted)
    return source


def v3d_test(arguments: list[str]) -> None:
    """`--v3d-test`: build for the host and run."""
    broken = None
    if "--break" in arguments:
        broken = arguments[arguments.index("--break") + 1]
    header_text = v3d_break_header(broken)
    started = time.time()
    V3D_WORK.mkdir(parents=True, exist_ok=True)
    log = V3D_WORK / "build.log"
    log.write_text("")
    ninja = tool("ninja", "ninja")
    tool("flex", "flex")
    bison = tool("bison", "bison")
    found = shutil.which("meson")
    meson_ok = found and version_tuple(subprocess.run(
        [found, "--version"], capture_output=True, text=True).stdout) >= MESON_MINIMUM
    venv = ensure_venv([REQUIREMENTS] + ([] if meson_ok else [REQUIREMENTS_MESON]), log, V3D_WORK)
    meson = Path(found) if meson_ok else venv / "meson"
    path = [str(venv), str(bison.parent), str(ninja.parent), os.environ.get("PATH", "")]
    env = {**os.environ, "PATH": os.pathsep.join(path)}
    source = v3d_tree(log)
    header = source / V3D_BREAK_HEADER
    if not header.exists() or header.read_text() != header_text:
        header.write_text(header_text)
    build = V3D_WORK / "build"
    if not (build / "build.ninja").exists():
        libdrm_archive = fetch(LIBDRM_URL, LIBDRM_SHA256, f"libdrm-{LIBDRM_VERSION}.tar.xz")
        # The headers of libdrm alone: none of its code is built, the layer
        # answers what the driver asks of it.
        headers = unpack(libdrm_archive, V3D_WORK / "libdrm")
        c_args = f"-DV3D_STAFETO -I{headers} -I{headers / 'include' / 'drm'}"
        options = [f"-D{key}={value}" for key, value in V3D_OPTIONS.items()]
        run(log, meson, "setup", build, source, *options,
            f"-Dc_args={c_args}", cwd=V3D_WORK, env=env)
    run(log, ninja, "-C", build, f"src/{V3D_TEST}", cwd=V3D_WORK, env=env)
    built = time.time() - started
    command = [str(build / "src" / V3D_TEST), str(V3D_PORT / "triangle.clif")]
    if "--update-sample" in arguments:
        command.append("--update-sample")
    if broken:
        command.append(V3D_BREAKS[broken])
    result = subprocess.run(command, capture_output=True, text=True)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    print(f"v3d test: built in {built:.0f} s, ran in {time.time() - started - built:.0f} s")
    if broken:
        if f"FAILED {V3D_BREAKS[broken]} " not in result.stdout:
            raise SystemExit(f"the break {broken} was not caught by {V3D_BREAKS[broken]}")
        print(f"the break {broken} is caught by {V3D_BREAKS[broken]}")
    elif result.returncode:
        raise SystemExit("the v3d tests failed")


def main() -> None:
    if "--v3d-test" in sys.argv[1:]:
        v3d_test(sys.argv[1:])
        return
    script = Path(__file__).read_bytes()
    relibc_stamp = stamp_of(ROOT / "target" / "relibc" / "stamp", "relibc", "cargo xtask relibc")
    libcxx_stamp = stamp_of(LIBCXX / "stamp", "libc++", "cargo xtask libcxx")
    text = stamp_text(script, port_bytes(), relibc_stamp, libcxx_stamp, requirements_digest())
    arguments = sys.argv[1:]
    if "--check" in arguments:
        print(text, end="")
        return
    clang, clangxx = tool("clang", "llvm"), tool("clang++", "llvm")
    ar, nm = tool("llvm-ar", "llvm"), tool("llvm-nm", "llvm")
    strip, ranlib = tool("llvm-strip", "llvm"), tool("llvm-ranlib", "llvm")
    if "--cross-file" in arguments:
        out = Path(arguments[arguments.index("--cross-file") + 1])
        out.write_text(cross_file(clang, clangxx, ar, nm, strip, ranlib,
                                  WORK / "stub" / "libstub.a"))
        return
    stamp = WORK / "stamp"
    library = WORK / "lib" / "libmesa.a"
    if stamp.exists() and stamp.read_text() == text and library.exists():
        print(f"mesa ready: {WORK}")
        return
    started = time.time()
    keep = WORK / "venv"
    shutil.rmtree(WORK / "src", ignore_errors=True)
    for child in WORK.glob("*") if WORK.exists() else []:
        if child != keep:
            shutil.rmtree(child, ignore_errors=True) if child.is_dir() else child.unlink()
    WORK.mkdir(parents=True, exist_ok=True)
    log = WORK / "build.log"
    log.write_text("")
    check_options()
    ninja = tool("ninja", "ninja")
    tool("flex", "flex")
    bison = tool("bison", "bison")
    meson, front = host_tools(log)
    path = [*map(str, front), str(bison.parent), str(ninja.parent), os.environ.get("PATH", "")]
    env = {**os.environ, "PATH": os.pathsep.join(path), "SOURCE_DATE_EPOCH": "1"}
    source = unpack(fetch(URL, SHA256, f"mesa-{VERSION}.tar.xz"), WORK / "src")
    libdrm_archive = fetch(LIBDRM_URL, LIBDRM_SHA256, f"libdrm-{LIBDRM_VERSION}.tar.xz")
    wrap = (source / "subprojects" / "libdrm.wrap").read_text()
    if LIBDRM_SHA256 not in wrap:
        raise SystemExit("subprojects/libdrm.wrap names another libdrm than the pinned one")
    cache = source / "subprojects" / "packagecache"
    cache.mkdir(exist_ok=True)
    shutil.copy(libdrm_archive, cache / libdrm_archive.name)
    apply_patches(source, log)
    copy_platform(source)
    # The stub of the C library's names, for meson's link probes.
    names = (archive_names(nm, RELIBC / "lib" / "libc.a")
             | archive_names(nm, RELIBC / "lib" / "libm.a"))
    stub_dir = WORK / "stub"
    stub_dir.mkdir()
    (stub_dir / "stub.s").write_text(stub_source(names))
    run(log, clang, "--target=aarch64-linux-gnu", "-c", stub_dir / "stub.s", "-o",
        stub_dir / "stub.o")
    run(log, ar, "rcs", stub_dir / "libstub.a", stub_dir / "stub.o")
    cross = WORK / "cross.ini"
    cross.write_text(cross_file(clang, clangxx, ar, nm, strip, ranlib, stub_dir / "libstub.a"))
    build = WORK / "build"
    run(log, meson, "setup", build, source, "--cross-file", cross, *meson_options(),
        cwd=WORK, env=env)
    # The default targets too (the libraries the options add are among them),
    # then the ones the archive is made of.
    options = json.loads(subprocess.run([str(meson), "introspect", "--buildoptions", str(build)],
                                        capture_output=True, text=True, check=True, env=env).stdout)
    different = configured_differences(options)
    if different:
        raise SystemExit("meson configured the build with other options than the required: "
                         + ", ".join(different))
    run(log, ninja, "-C", build, cwd=WORK, env=env)
    run(log, ninja, "-C", build, *ARCHIVES, cwd=WORK, env=env)
    found = sorted(str(p.relative_to(build)) for p in build.rglob("*.a")
                   if p.relative_to(build).parts[0] != "subprojects")
    extra = unlisted_archives(found)
    if extra:
        raise SystemExit("the build made static libraries the archive does not account for "
                         "(ARCHIVES, EXCLUDED): " + " ".join(extra))
    (WORK / "lib").mkdir()
    merge_archives(ar, build, library, log)
    include = WORK / "include"
    for directory in HEADER_DIRS:
        shutil.copytree(source / "include" / directory, include / directory)
    (WORK / "NOTICES").write_text(notices(source, source / "subprojects" / f"libdrm-{LIBDRM_VERSION}"))
    (WORK / "LICENSE").write_text((source / "docs" / "license.rst").read_text())
    # No name is defined twice, and the names the library leaves undefined
    # must be the C library's or the C++ runtime's.
    listing = subprocess.run([str(nm), "--format=posix", "-A", "--defined-only", "--extern-only",
                              str(library)], capture_output=True, text=True, check=True).stdout
    twice = strong_duplicates(listing)
    if twice:
        raise SystemExit("names the archive defines more than once: "
                         + " ".join(f"{n} ({len(m)})" for n, m in sorted(twice.items())[:20]))
    # No strong name of the archive is one of the C library's or the C++
    # runtime's (Mesa's own threads, dropped by patch 0003, would be).
    mine = strong_names(subprocess.run(
        [str(nm), "--format=posix", "--defined-only", "--extern-only", str(library)],
        capture_output=True, text=True, check=True).stdout)
    shared: dict[str, set[str]] = {}
    for other in (RELIBC / "lib" / "libc.a", RELIBC / "lib" / "libm.a",
                  *(LIBCXX / "lib" / n for n in ("libc++.a", "libc++abi.a", "libunwind.a"))):
        theirs = strong_names(subprocess.run(
            [str(nm), "--format=posix", "--defined-only", "--extern-only", str(other)],
            capture_output=True, text=True, check=True).stdout)
        for name in mine & theirs:
            shared.setdefault(name, set()).add(other.name)
    if shared:
        raise SystemExit("names the archive defines that the C library or the C++ runtime defines "
                         "too: " + " ".join(f"{n} ({', '.join(sorted(o))})"
                                            for n, o in sorted(shared.items())[:20]))
    listing = subprocess.run([str(nm), "--format=posix", str(library)], capture_output=True,
                             text=True, check=True).stdout
    defined, undefined = parse_nm(listing)
    known = set(names)
    for lib in ("libc++.a", "libc++abi.a", "libunwind.a"):
        known |= archive_names(nm, LIBCXX / "lib" / lib)
    stray = strays(undefined - defined, known)
    if stray:
        (WORK / "undefined.txt").write_text("\n".join(stray) + "\n")
        raise SystemExit(f"names the library needs and nothing defines ({len(stray)}): "
                         + " ".join(stray[:40]))
    shutil.rmtree(build)
    shutil.rmtree(WORK / "src")
    stamp.write_text(text)
    size = library.stat().st_size
    print(f"mesa ready: {WORK} ({size} bytes of libmesa.a, built in {time.time() - started:.0f} s)")


if __name__ == "__main__":
    main()
