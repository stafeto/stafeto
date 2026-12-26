// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! `memcpy` of the service: the routine of `virtio_net::copy`, as in `netd`. The programs build
//! with strict alignment, and the `memcpy` of compiler_builtins reads a source that is not
//! aligned like its destination one byte at a time, which a tunnelled packet does three times.
//! The routine is right in this service: every byte it copies is in ordinary memory (the frames
//! in the object `net`, the buffers of the service; the service maps no device window), and the
//! kernel leaves SCTLR_EL1.A clear for EL0 (kcore/src/sysreg.rs). The ranges do not overlap
//! (`memcpy`); `memmove` stays compiler_builtins'. The tests of `virtio-net` compare the routine
//! with `copy_from_slice`.

core::arch::global_asm!(
    ".global memcpy",
    ".type memcpy, %function",
    "memcpy:",
    virtio_net::copy_body!(),
    ".size memcpy, . - memcpy"
);
