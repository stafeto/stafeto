/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * SHIM, removed in step 2 of plan G8v (timerfd in the C library). The build
 * of the Wayland stack compiles this file only when libc.a of the sysroot
 * does not define timerfd_create, so that programs link; the call fails with
 * ENOSYS. It is no part of libc.
 */

#include <errno.h>

int
timerfd_create (int clockid, int flags)
{
  (void) clockid;
  (void) flags;
  errno = ENOSYS;
  return -1;
}
