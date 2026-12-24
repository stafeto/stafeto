// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

// Children that crash, and what their parent finds afterwards: no core by
// default, a core in a file of the owner alone once RLIMIT_CORE allows it,
// and cores on the console (STAFETO_CORE=console), which `cargo xtask
// core-probe` opens in a debugger.

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NOINLINE __attribute__((noinline))

#define CHECK(c)                                                    \
    do {                                                            \
        if (!(c)) {                                                 \
            printf("core-probe: check failed at line %d, errno %d\n", \
                   __LINE__, errno);                                \
            exit(1);                                                \
        }                                                           \
    } while (0)

static sem_t ready, never;
static volatile unsigned long spins;
// What the debugger reads back from the core.
volatile unsigned long probe_magic = 0x5171f0e70c0de;
static volatile int *volatile nowhere;

NOINLINE static void *probe_waiter(void *arg) {
    sem_post(&ready);
    while (sem_wait(&never) != 0) {
    }
    return arg;
}

NOINLINE static void *probe_spinner(void *arg) {
    sem_post(&ready);
    for (;;) {
        spins++;
    }
    return arg;
}

NOINLINE static void probe_crash(volatile unsigned long *seen) {
    *seen = probe_magic;
    *nowhere = 1;
}

NOINLINE static void probe_outer(void) {
    volatile unsigned long seen = 0;
    probe_crash(&seen);
    spins += seen;
}

NOINLINE static void probe_abort(void) {
    abort();
}

static void threads(void) {
    pthread_t a, b;
    CHECK(pthread_create(&a, NULL, probe_waiter, NULL) == 0);
    CHECK(pthread_create(&b, NULL, probe_spinner, NULL) == 0);
    CHECK(sem_wait(&ready) == 0);
    CHECK(sem_wait(&ready) == 0);
    // Both are where they stay: the spinner runs, the waiter waits.
    struct timespec pause = {0, 20 * 1000 * 1000};
    nanosleep(&pause, NULL);
}

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

// Forks a child that runs `body`; returns its PID and the signal it died of.
static pid_t crash(void (*body)(void), int *signal, long long *took) {
    long long start = now_ms();
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        body();
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status));
    *signal = WTERMSIG(status);
    *took = now_ms() - start;
    return child;
}

static void allow(void) {
    struct rlimit limit = {RLIM_INFINITY, RLIM_INFINITY};
    CHECK(setrlimit(RLIMIT_CORE, &limit) == 0);
}

static void without_limit(void) {
    probe_outer();
}

static void with_threads(void) {
    allow();
    threads();
    probe_outer();
}

static void by_abort(void) {
    allow();
    probe_abort();
}

static void small_limit(void) {
    struct rlimit limit = {4096, 4096};
    CHECK(setrlimit(RLIMIT_CORE, &limit) == 0);
    probe_outer();
}

// The program init starts has no segments in the layer's map and cannot
// fork: it spawns itself from the root, and that copy runs the cases.
static int spawn_cases(void) {
    char *argv[] = {"core-child", "cases", NULL};
    char *envp[] = {NULL};
    pid_t child;
    errno = posix_spawn(&child, "/bin/core-child", NULL, NULL, argv, envp);
    CHECK(errno == 0);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "cases") != 0) {
        return spawn_cases();
    }
    CHECK(sem_init(&ready, 0, 0) == 0);
    CHECK(sem_init(&never, 0, 0) == 0);
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_CORE, &limit) == 0);
    CHECK(limit.rlim_cur == 0);

    int signal;
    long long took;
    char name[64];
    struct stat st;
    pid_t child = crash(without_limit, &signal, &took);
    CHECK(signal == SIGSEGV);
    snprintf(name, sizeof name, "core.%d", (int)child);
    CHECK(stat(name, &st) != 0 && errno == ENOENT);
    printf("core-probe: no core by default ok, %lld ms\n", took);

    child = crash(with_threads, &signal, &took);
    CHECK(signal == SIGSEGV);
    snprintf(name, sizeof name, "core.%d", (int)child);
    CHECK(stat(name, &st) == 0);
    CHECK((st.st_mode & 07777) == 0600 && st.st_uid == geteuid());
    char magic[4];
    int fd = open(name, O_RDONLY);
    CHECK(fd >= 0 && read(fd, magic, 4) == 4 && memcmp(magic, "\177ELF", 4) == 0);
    close(fd);
    printf("core-probe: core file of 3 threads ok, %lld bytes, %lld ms\n",
           (long long)st.st_size, took);
    unlink(name);

    child = crash(small_limit, &signal, &took);
    CHECK(signal == SIGSEGV);
    snprintf(name, sizeof name, "core.%d", (int)child);
    CHECK(stat(name, &st) == 0 && st.st_size == 4096);
    printf("core-probe: a core within RLIMIT_CORE ok\n");
    unlink(name);

    CHECK(setenv("STAFETO_CORE", "console", 1) == 0);
    crash(with_threads, &signal, &took);
    CHECK(signal == SIGSEGV);
    printf("core-probe: core on the console ok, %lld ms\n", took);
    crash(by_abort, &signal, &took);
    CHECK(signal == SIGABRT);
    printf("core-probe: core of abort ok, %lld ms\n", took);
    printf("core-probe: ok\n");
    return 0;
}
