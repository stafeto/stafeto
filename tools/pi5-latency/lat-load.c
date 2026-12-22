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
// With the rates HOG_HZ and CHURN_HZ (rounds a second on each CPU) the load is paced instead of
// saturating: each thread does one round at each of its absolute deadlines (CLOCK_MONOTONIC), a
// deadline that is already past when the round ends is counted as missed and skipped, as the
// paced load of tests/wake-latency does. At the end the program prints the seconds it ran, the
// rounds, the missed deadlines and the rates achieved, which the analysis checks against the
// stafeto side.
//
// usage: lat-load CPUS [HOG_HZ CHURN_HZ]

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
#include <time.h>
#include <unistd.h>

#define MAX_THREADS 128
#define LARGE (1024 * 4096UL)
#define CPUS_MAX 8

static atomic_int run = 1;
static atomic_ulong hogs[CPUS_MAX], churns[CPUS_MAX];
static atomic_ulong churn_failed;
static atomic_ulong hog_missed[CPUS_MAX], churn_missed[CPUS_MAX];
static unsigned long hog_hz, churn_hz;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

// Sleeps to the absolute `deadline`.
static void sleep_to(uint64_t deadline) {
    struct timespec ts = { .tv_sec = deadline / 1000000000ULL, .tv_nsec = deadline % 1000000000ULL };
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) != 0) {}
}

// The next deadline after a round that began for `deadline`: one period on, and the periods that
// have passed already are skipped and counted.
static uint64_t advance(uint64_t deadline, uint64_t period, atomic_ulong *missed) {
    deadline += period;
    uint64_t now = now_ns();
    if (now > deadline) {
        uint64_t skipped = (now - deadline) / period + 1;
        atomic_fetch_add(missed, skipped);
        deadline += skipped * period;
    }
    return deadline;
}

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
    uint64_t period = hog_hz ? 1000000000ULL / hog_hz : 0;
    uint64_t deadline = now_ns() + period;
    while (atomic_load(&run)) {
        if (period) sleep_to(deadline);
        for (int i = 0; i < 4096; i++) {
            value = value * 6364136223846793005ULL + 1;
            __asm__ volatile("" : "+r"(value));
        }
        atomic_fetch_add(&hogs[cpu], 1);
        if (period) deadline = advance(deadline, period, &hog_missed[cpu]);
        else sched_yield();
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
    uint64_t period = churn_hz ? 1000000000ULL / churn_hz : 0;
    uint64_t deadline = now_ns() + period;
    while (atomic_load(&run)) {
        if (period) sleep_to(deadline);
        if (churn_round() != 0) {
            atomic_fetch_add(&churn_failed, 1);
            usleep(1000);
        } else {
            atomic_fetch_add(&churns[cpu], 1);
        }
        if (period) deadline = advance(deadline, period, &churn_missed[cpu]);
        else sched_yield();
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
    if (argc > 3) {
        hog_hz = strtoul(argv[2], NULL, 10);
        churn_hz = strtoul(argv[3], NULL, 10);
    }
    uint64_t began = now_ns();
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
    uint64_t seconds_ns = now_ns() - began;
    unsigned long h = 0, c = 0, hm = 0, cm = 0;
    for (int i = 0; i < CPUS_MAX; i++) {
        h += atomic_load(&hogs[i]);
        c += atomic_load(&churns[i]);
        hm += atomic_load(&hog_missed[i]);
        cm += atomic_load(&churn_missed[i]);
    }
    printf("mode=%s\ncpus=%d\nseconds=%.3f\n", hog_hz ? "paced" : "saturating", cpus, (double)seconds_ns / 1e9);
    printf("hog_hz_target=%lu\nchurn_hz_target=%lu\n", hog_hz, churn_hz);
    printf("hog_rounds=%lu\nchurn_rounds=%lu\nchurn_failed=%lu\nhog_missed=%lu\nchurn_missed=%lu\n", h, c,
           atomic_load(&churn_failed), hm, cm);
    printf("hog_rate_per_cpu=%.2f\nchurn_rate_per_cpu=%.2f\n", (double)h / cpus / ((double)seconds_ns / 1e9),
           (double)c / cpus / ((double)seconds_ns / 1e9));
    return 0;
}
