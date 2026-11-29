/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * SHIM, removed in step 2 of plan G8v (signalfd in the C library). The build
 * of the Wayland stack compiles this file only when libc.a of the sysroot
 * does not define signalfd, so that programs link; the call fails with
 * ENOSYS. It is no part of libc.
 */

#include <errno.h>
#include <sys/signalfd.h>

int
signalfd (int fd, const sigset_t *mask, int flags)
{
  (void) fd;
  (void) mask;
  (void) flags;
  errno = ENOSYS;
  return -1;
}
