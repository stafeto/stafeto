// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/*
 * What a program gets from the CPUs of the machine (stafeto#1289): the same
 * compute work on one POSIX thread and shared by one thread per CPU (four
 * threads on one CPU), and the time of a call to the file service while
 * nothing else runs and while every thread computes. The program prints one
 * line of figures; `cargo xtask smp-speedup` judges them.
 */

#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MOST 32
#define ONE_CPU_THREADS 4
#define ROUNDS 5
#define CALLS 200
/* The time one thread needs for the whole work, about. */
#define TARGET_NS 400000000ULL
#define CHUNK 1000000ULL

#define CHECK(c)                                                                 \
    do {                                                                         \
        if (!(c)) {                                                              \
            printf("smp-speedup: check failed at line %d\n", __LINE__);          \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static volatile uint64_t sink;
static int arrived;
static int stop;

static uint64_t now(void)
{
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

/* A line for each phase, so that a run that stops says where. */
static void say_phase(const char *what, uint64_t ns)
{
    printf("smp-speedup: %s, %llu ns\n", what, (unsigned long long)ns);
    fflush(stdout);
}

/* Integer work with no closed form (xorshift), in registers alone. */
static uint64_t work(uint64_t steps)
{
    uint64_t x = 88172645463325252ULL;
    for (uint64_t n = 0; n < steps; n++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
    }
    return x;
}

static void *works(void *steps)
{
    sink = work(*(const uint64_t *)steps);
    return NULL;
}

/*
 * A worker of the loaded phase: once it runs, on the CPU the layer gave it,
 * it takes a level of SCHED_RR below the caller's, so that the caller's
 * times are those of the call and the wake.
 */
static void *works_until_stopped(void *unused)
{
    (void)unused;
    struct sched_param low = {0};
    low.sched_priority = sched_get_priority_max(SCHED_RR) - 1;
    CHECK(pthread_setschedparam(pthread_self(), SCHED_RR, &low) == 0);
    __atomic_add_fetch(&arrived, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(&stop, __ATOMIC_RELAXED))
        sink = work(CHUNK / 100);
    return NULL;
}

/* The time of `total` steps shared by `threads`. */
static uint64_t timed(int threads, uint64_t total)
{
    pthread_t made[MOST];
    uint64_t share = total / (uint64_t)threads;
    uint64_t began = now();
    for (int n = 0; n < threads; n++)
        CHECK(pthread_create(&made[n], NULL, works, &share) == 0);
    for (int n = 0; n < threads; n++)
        CHECK(pthread_join(made[n], NULL) == 0);
    return now() - began;
}

static int by_value(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

struct latency {
    uint64_t median, p99, most;
};

/*
 * The times of `stat("/")`, a request to the file service, one a millisecond.
 * The caller takes the highest level of SCHED_FIFO the process may, above the
 * computing threads; `raised` says whether it was given one.
 */
static struct latency calls(int *raised)
{
    static uint64_t took[CALLS];
    struct sched_param old, high;
    int policy;
    CHECK(pthread_getschedparam(pthread_self(), &policy, &old) == 0);
    /* The highest level of SCHED_FIFO the process may take: the priority of
     * a SCHED_OTHER thread (0) says nothing of its level. */
    high = old;
    *raised = 0;
    for (int p = sched_get_priority_max(SCHED_FIFO); p > 0 && !*raised; p--) {
        high.sched_priority = p;
        *raised = pthread_setschedparam(pthread_self(), SCHED_FIFO, &high) == 0;
    }
    for (int n = 0; n < CALLS; n++) {
        struct timespec pause = {0, 1000000};
        struct stat s;
        CHECK(nanosleep(&pause, NULL) == 0);
        uint64_t began = now();
        CHECK(stat("/", &s) == 0);
        took[n] = now() - began;
    }
    if (*raised)
        CHECK(pthread_setschedparam(pthread_self(), policy, &old) == 0);
    qsort(took, CALLS, sizeof took[0], by_value);

    return (struct latency){took[CALLS / 2], took[CALLS * 99 / 100], took[CALLS - 1]};
}

int main(void)
{
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    CHECK(cpus >= 1);
    int threads = cpus == 1 ? ONE_CPU_THREADS : cpus > MOST ? MOST : (int)cpus;

    /* The steps that take TARGET_NS on this machine. */
    uint64_t began = now();
    sink = work(CHUNK);
    uint64_t chunk = now() - began;
    uint64_t total = CHUNK * (TARGET_NS / (chunk ? chunk : 1) + 1);

    say_phase("calibrated", chunk);
    /* The shortest of each, in turns, so that a slow stretch of the host
     * falls on both. */
    uint64_t one = UINT64_MAX, many = UINT64_MAX;
    for (int round = 0; round < ROUNDS; round++) {
        uint64_t took = timed(1, total);
        one = took < one ? took : one;
        took = timed(threads, total);
        many = took < many ? took : many;
    }
    say_phase("one thread", one);
    say_phase("threads", many);

    int raised_idle, raised;
    struct latency idle = calls(&raised_idle);
    say_phase("idle calls", idle.most);
    pthread_t made[MOST];
    struct sched_param top = {0};
    top.sched_priority = sched_get_priority_max(SCHED_FIFO);
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &top) == 0);
    for (int n = 0; n < threads; n++)
        CHECK(pthread_create(&made[n], NULL, works_until_stopped, NULL) == 0);
    /* A sleep, so that a worker below the main thread's level runs too. */
    while (__atomic_load_n(&arrived, __ATOMIC_SEQ_CST) < threads) {
        struct timespec pause = {0, 1000000};
        CHECK(nanosleep(&pause, NULL) == 0);
    }
    say_phase("all computing", 0);
    struct latency loaded = calls(&raised);
    __atomic_store_n(&stop, 1, __ATOMIC_RELAXED);
    for (int n = 0; n < threads; n++)
        CHECK(pthread_join(made[n], NULL) == 0);

    printf("smp-speedup: result cpus=%ld threads=%d one_ns=%llu many_ns=%llu "
           "idle_median_ns=%llu idle_p99_ns=%llu idle_max_ns=%llu "
           "loaded_median_ns=%llu loaded_p99_ns=%llu loaded_max_ns=%llu raised=%d\n",
           cpus, threads, (unsigned long long)one, (unsigned long long)many,
           (unsigned long long)idle.median, (unsigned long long)idle.p99,
           (unsigned long long)idle.most, (unsigned long long)loaded.median,
           (unsigned long long)loaded.p99, (unsigned long long)loaded.most,
           raised && raised_idle);
    return 0;
}
