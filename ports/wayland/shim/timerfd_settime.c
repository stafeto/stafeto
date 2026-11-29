/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * SHIM, removed in step 2 of plan G8v (timerfd in the C library). The build
 * of the Wayland stack compiles this file only when libc.a of the sysroot
 * does not define timerfd_settime, so that programs link; the call fails with
 * ENOSYS. It is no part of libc.
 */

#include <errno.h>
#include <sys/timerfd.h>

int
timerfd_settime (int fd, int flags, const struct itimerspec *new_value,
                 struct itimerspec *old_value)
{
  (void) fd;
  (void) flags;
  (void) new_value;
  (void) old_value;
  errno = ENOSYS;
  return -1;
}
