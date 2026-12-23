/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include "fdx.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef FDX_GUEST
#define FDX_SELF "/bin/posix-fdx"
#else
#define FDX_SELF "/proc/self/exe"
#endif

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "exec-eventfd") == 0) return fdx_eventfd_exec_child(argv);
    if (argc == 6 && strcmp(argv[1], "exec-timerfd") == 0) return fdx_timerfd_exec_child(argv);
    if (argc == 4 && strcmp(argv[1], "exec-signalfd") == 0) return fdx_signalfd_exec_child(argv);
    if (argc == 5 && strcmp(argv[1], "exec-memfd") == 0) return fdx_memfd_exec_child(argv);
#ifdef FDX_GUEST
    /* A program the image starts has no region map, which fork needs: a file-loaded image has
     * one, so the probe starts itself once from its file. */
    if (argc == 1) {
        char *next[] = {"posix-fdx", "loaded", NULL}, *env[] = {NULL};
        execve("/bin/posix-fdx", next, env);
        printf("posix-fdx: exec failed\n");
        return 3;
    }
#else
    (void)argc;
    /* A hang ends the probe on the runner. */
    alarm(120);
#endif
    printf("posix-fdx: begin\n");
    fflush(stdout);
    fdx_self = FDX_SELF;
    fdx_peercred();
    fdx_queue();
    fdx_scm();
    fdx_eventfd();
    fdx_flock();
    fdx_timerfd();
    fdx_memfd();
    fdx_signalfd();
    fdx_mmap();
    fdx_epipe();
    printf("posix-fdx: end\n");
    printf("posix-fdx: ok\n");
    fflush(stdout);
    return 0;
}
