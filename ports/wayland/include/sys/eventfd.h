/* SPDX-License-Identifier: MIT */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * SHIM, removed in step 2 of plan G8v. The sysroot of relibc has no
 * <sys/eventfd.h> until that step adds eventfd; the build scripts of the
 * Wayland stack put this directory after the sysroot's own headers
 * (-idirafter), so the header of relibc wins as soon as it exists.
 *
 * The names and values are the ones of Linux (eventfd(2)).
 */

#ifndef STAFETO_SHIM_SYS_EVENTFD_H
#define STAFETO_SHIM_SYS_EVENTFD_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t eventfd_t;

#define EFD_SEMAPHORE 1
#define EFD_CLOEXEC 02000000
#define EFD_NONBLOCK 04000

int eventfd(unsigned int initval, int flags);
int eventfd_read(int fd, eventfd_t *value);
int eventfd_write(int fd, eventfd_t value);

#ifdef __cplusplus
}
#endif

#endif
