/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The probe of the calls Wayland needs. Every check prints one line "name: outcome" (the name is
 * "part.row", the outcome a short word) and the same files are built for Linux, so that the
 * lines of the guest can be set against the lines of Linux (tools of `cargo xtask posix-fdx`).
 * A line holds no pid, address or time. */

#ifndef FDX_H
#define FDX_H

#define _GNU_SOURCE
#include <stdio.h>

/* One row: "name: yes" when `ok`, "name: no" otherwise. */
static inline void row(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "yes" : "no");
    fflush(stdout);
}

/* The parts, one file each. */
void fdx_peercred(void);
void fdx_queue(void);
void fdx_scm(void);
void fdx_eventfd(void);
void fdx_flock(void);
void fdx_timerfd(void);
void fdx_memfd(void);
void fdx_mmap(void);
void fdx_signalfd(void);
void fdx_epipe(void);
/* The program's own path (to exec itself) and the child of the exec rows: 0 when its checks hold. */
extern const char *fdx_self;
int fdx_eventfd_exec_child(char **argv);
/* The child of the exec row of timerfd (the descriptors are argv[3] to argv[5]). */
int fdx_timerfd_exec_child(char **argv);
int fdx_memfd_exec_child(char **argv);
/* The child of the exec row of signalfd (the descriptor is argv[3]). */
int fdx_signalfd_exec_child(char **argv);

#endif
