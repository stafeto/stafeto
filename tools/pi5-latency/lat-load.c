// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
//
// The load of tests/wake-latency for Linux: on each CPU one hog thread and one churn thread, at
// the default policy (SCHED_OTHER), each pinned to its CPU. The hog does rounds of 4096
// multiply-adds and yields, as the hog of stafeto does. A churn round is the work of the stafeto
// churn thread done the way Linux does it: a child process with 128 threads that never run
// (stafeto makes 128 stopped threads in a child it then kills), the process ended, and a 4 MiB
// memory object made, zeroed and dropped (a mapping that is touched whole and unmapped). The
// counts of rounds are printed at SIGTERM or SIGINT, as `hog_rounds=`, `churn_rounds=` and
// `churn_failed=`, so that the rounds a second of the two systems can be compared.
//
// usage: lat-load CPUS

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_THREADS 128
#define LARGE (1024 * 4096UL)
#define CPUS_MAX 8

static atomic_int run = 1;
static atomic_ulong hogs[CPUS_MAX], churns[CPUS_MAX];
static atomic_ulong churn_failed;

static void pin(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    pthread_setaffinity_np(pthread_self(), sizeof set, &set);
}

static void *hog(void *arg) {
    int cpu = (int)(intptr_t)arg;
    pin(cpu);
    uint64_t value = 1;
    while (atomic_load(&run)) {
        for (int i = 0; i < 4096; i++) {
            value = value * 6364136223846793005ULL + 1;
            __asm__ volatile("" : "+r"(value));
        }
        atomic_fetch_add(&hogs[cpu], 1);
        sched_yield();
    }
    return NULL;
}

static void *parked(void *arg) {
    (void)arg;
    for (;;) pause();
    return NULL;
}

// The child: threads that stay parked, then the end of the process, which ends them.
static void child(void) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 16384);
    for (int i = 0; i < MAX_THREADS; i++) {
        pthread_t t;
        if (pthread_create(&t, &attr, parked, NULL) != 0) break;
    }
    _exit(0);
}

static int churn_round(void) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) child();
    int status;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    char *p = mmap(NULL, LARGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return -1;
    for (size_t off = 0; off < LARGE; off += 4096) p[off] = 1;
    munmap(p, LARGE);
    return 0;
}

static void *churn(void *arg) {
    int cpu = (int)(intptr_t)arg;
    pin(cpu);
    while (atomic_load(&run)) {
        if (churn_round() != 0) {
            atomic_fetch_add(&churn_failed, 1);
            usleep(1000);
            continue;
        }
        atomic_fetch_add(&churns[cpu], 1);
        sched_yield();
    }
    return NULL;
}

static void stop(int sig) {
    (void)sig;
    atomic_store(&run, 0);
}

int main(int argc, char **argv) {
    int cpus = argc > 1 ? atoi(argv[1]) : 4;
    if (cpus < 1 || cpus > CPUS_MAX) return 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = stop;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    pthread_t th[2 * CPUS_MAX];
    int n = 0;
    for (int cpu = 0; cpu < cpus; cpu++) {
        pthread_create(&th[n++], NULL, hog, (void *)(intptr_t)cpu);
        pthread_create(&th[n++], NULL, churn, (void *)(intptr_t)cpu);
    }
    while (atomic_load(&run)) pause();
    for (int i = 0; i < n; i++) pthread_join(th[i], NULL);
    unsigned long h = 0, c = 0;
    for (int i = 0; i < CPUS_MAX; i++) {
        h += atomic_load(&hogs[i]);
        c += atomic_load(&churns[i]);
    }
    printf("hog_rounds=%lu\nchurn_rounds=%lu\nchurn_failed=%lu\n", h, c, atomic_load(&churn_failed));
    return 0;
}
