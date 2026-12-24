/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A dynamically linked program whose PT_TLS holds zeroes alone (no bytes in
 * the file), aligned to a whole page: the largest alignment there is, in the
 * main thread, a new thread and the child of fork. */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static _Alignas(4096) _Thread_local char page[100];
static _Thread_local long after;

static int fresh(const char *who) {
    int good = (uintptr_t)page % 4096 == 0 && (uintptr_t)__builtin_thread_pointer() % 4096 == 0;
    for (unsigned i = 0; i < sizeof page; i++) good &= page[i] == 0;
    good &= after == 0;
    good &= (uintptr_t)&errno > (uintptr_t)&after && (uintptr_t)&errno >= (uintptr_t)(page + 100);
    errno = 0;
    good &= close(-1) == -1 && errno == EBADF;
    for (unsigned i = 0; i < sizeof page; i++) good &= page[i] == 0;
    good &= after == 0;
    page[99] = 1;
    after = 2;
    good &= page[99] == 1 && after == 2;
    if (!good) printf("so-tbss: %s failed\n", who);
    return !good;
}

static void *worker(void *arg) {
    return (void *)(intptr_t)fresh(arg);
}

static int in_thread(const char *who) {
    pthread_t t;
    void *r = NULL;
    if (pthread_create(&t, NULL, worker, (void *)who) || pthread_join(t, &r)) return 1;
    return (int)(intptr_t)r;
}

int main(void) {
    int bad = fresh("main");
    bad |= in_thread("thread");
    bad |= page[99] != 1 || after != 2;
    pid_t child = fork();
    if (child == 0) _exit(page[99] != 1 || after != 2 || in_thread("thread of the child"));
    int status = -1;
    bad |= child <= 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
           WEXITSTATUS(status) != 0;
    if (!bad) puts("so-tbss: ok");
    return bad;
}
