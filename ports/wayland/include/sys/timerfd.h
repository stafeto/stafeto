/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * SHIM, removed in step 2 of plan G8v. The sysroot of relibc has no
 * <sys/timerfd.h> until that step adds timerfd; the build scripts of the
 * Wayland stack put this directory after the sysroot's own headers
 * (-idirafter), so the header of relibc wins as soon as it exists.
 *
 * The names and values are the ones of Linux (timerfd_create(2)).
 */

#ifndef STAFETO_SHIM_SYS_TIMERFD_H
#define STAFETO_SHIM_SYS_TIMERFD_H

#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TFD_CLOEXEC 02000000
#define TFD_NONBLOCK 04000
#define TFD_TIMER_ABSTIME 1
#define TFD_TIMER_CANCEL_ON_SET 2

int timerfd_create(int clockid, int flags);
int timerfd_settime(int fd, int flags, const struct itimerspec *new_value,
                    struct itimerspec *old_value);
int timerfd_gettime(int fd, struct itimerspec *curr_value);

#ifdef __cplusplus
}
#endif

#endif
