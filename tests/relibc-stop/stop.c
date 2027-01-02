/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The POSIX programs of the probes of the stop of the process service.
 * `handle` takes SIGTERM with a handler, says so and exits with 0. `ignore`
 * ignores SIGTERM and never ends by itself: the process service kills it with
 * SIGKILL after its wait (xtask nvme-persist stop-handlers).
 * `save` is that of xtask user-flood stop, beside `ignore`. At SIGTERM it
 * writes a file, makes 50 requests of the process service, reads the file back
 * and exits with 0. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t got_term;

static void on_term(int signo) {
    (void)signo;
    got_term = 1;
}

static void set_action(void (*handler)(int)) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
}

#define REQUESTS 50
#define SAVED "/tmp/saved"

static char state[4096];

/* What `save` does once it has SIGTERM: 0 when the file is whole. */
static int save(void) {
    struct timespec from, to;
    char back[sizeof state];
    clock_gettime(CLOCK_MONOTONIC, &from);
    for (size_t i = 0; i < sizeof state; i++)
        state[i] = (char)(i * 31 + 7);
    mkdir("/tmp", 0777);
    int fd = open(SAVED, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0 || write(fd, state, sizeof state) != (ssize_t)sizeof state || close(fd) != 0)
        return 1;
    for (int i = 0; i < REQUESTS; i++)
        if (kill(getpid(), 0) != 0)
            return 1;
    fd = open(SAVED, O_RDONLY);
    if (fd < 0 || read(fd, back, sizeof back) != (ssize_t)sizeof back ||
        memcmp(back, state, sizeof state) != 0)
        return 1;
    close(fd);
    clock_gettime(CLOCK_MONOTONIC, &to);
    printf("relibc-stop: saver: file intact after %d requests in %lld ms\n", REQUESTS,
           (long long)(to.tv_sec - from.tv_sec) * 1000 + (to.tv_nsec - from.tv_nsec) / 1000000);
    fflush(stdout);
    return 0;
}

/* storm.c */
int storm(void);
int storm_child(void);

int main(int argc, char **argv) {
    const char *mode = argc >= 2 ? argv[1] : "handle";
    if (strcmp(mode, "storm") == 0)
        return storm();
    if (strcmp(mode, "storm-child") == 0)
        return storm_child();
    if (strcmp(mode, "save") == 0) {
        set_action(on_term);
        printf("relibc-stop: saver ready\n");
        fflush(stdout);
        while (!got_term)
            sleep(1);
        if (save() != 0) {
            printf("relibc-stop: saver: failed, errno %d\n", errno);
            return 1;
        }
        return 0;
    }
    int ignore = argc >= 2 && strcmp(argv[1], "ignore") == 0;
    set_action(ignore ? SIG_IGN : on_term);
    printf("relibc-stop: %s ready\n", ignore ? "ignorer" : "handler");
    fflush(stdout);
    for (;;) {
        if (got_term) {
            printf("relibc-stop: handler got SIGTERM and exits\n");
            fflush(stdout);
            return 0;
        }
        sleep(1);
    }
}
