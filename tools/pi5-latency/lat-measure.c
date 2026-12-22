// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
//
// The measuring thread of tests/wake-latency for Linux: one thread at SCHED_FIFO 80 pinned to one
// CPU, with its memory locked (mlockall), that sleeps to absolute deadlines 1 ms apart on
// CLOCK_MONOTONIC and records how late each wake-up came: the same rule as the stafeto program
// (a deadline missed by whole periods is counted and the next deadline is the first one after
// now), the same histogram (1 us buckets to 1 ms, 10 us buckets to 10 ms, a count above), the
// same keys of the record, the first 64 wake-ups later than 50 us and the first 512 later than
// 200 us with their times in the phase. With `mhz` the clock of the CPU is measured at the end of
// the phase while the load still runs (a chain of dependent additions against the counter).
//
// usage: lat-measure SECONDS PHASE CPU [mhz] > record

#define _GNU_SOURCE
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define PERIOD_NS 1000000ULL
#define FINE 1000
#define COARSE 900
#define OVER_US 10000
#define WORST 8
#define LATE 64
#define LATE_NS 50000ULL
#define BIG 512
#define BIG_NS 200000ULL

static uint32_t fine[FINE], coarse[COARSE];
static uint64_t late_at[LATE][2], big_at[BIG][2], worst[WORST];

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

static inline uint64_t cnt(void) {
    uint64_t v;
    __asm__ volatile("isb\n mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t frq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static uint64_t chain(uint64_t n) {
    uint64_t x = 0;
    __asm__ volatile(
        "1:\n"
        "add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n"
        "add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n"
        "add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n"
        "add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n add %0,%0,#1\n"
        "subs %1,%1,#1\n b.ne 1b\n"
        : "+r"(x), "+r"(n)::"cc");
    return x;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    uint64_t secs = strtoull(argv[1], NULL, 10);
    const char *phase = argv[2];
    int cpu = atoi(argv[3]);
    int mhz = argc > 4 && strcmp(argv[4], "mhz") == 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof set, &set) != 0) { perror("affinity"); return 1; }
    struct sched_param sp = { .sched_priority = 80 };
    if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) { perror("SCHED_FIFO"); return 1; }
    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) { perror("mlockall"); return 1; }

    uint64_t n = 0, missed = 0, over = 0, min = UINT64_MAX, max = 0, late_n = 0, big_n = 0;
    unsigned __int128 sum = 0;
    uint64_t begun = now_ns();
    uint64_t end = begun + secs * 1000000000ULL;
    uint64_t deadline = now_ns() + PERIOD_NS;
    while (deadline < end) {
        struct timespec ts = { .tv_sec = deadline / 1000000000ULL, .tv_nsec = deadline % 1000000000ULL };
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) != 0) {}
        uint64_t t = now_ns();
        uint64_t late = t > deadline ? t - deadline : 0;
        n++;
        if (late < min) min = late;
        if (late > max) max = late;
        sum += late;
        uint64_t us = late / 1000;
        if (us < FINE) fine[us]++;
        else if (us < OVER_US) coarse[(us - FINE) / 10]++;
        else over++;
        if (late > worst[WORST - 1]) {
            int at = WORST - 1;
            while (at > 0 && worst[at - 1] < late) { worst[at] = worst[at - 1]; at--; }
            worst[at] = late;
        }
        if (late > LATE_NS) {
            if (late_n < LATE) { late_at[late_n][0] = (deadline - begun) / 1000; late_at[late_n][1] = us; }
            late_n++;
        }
        if (late > BIG_NS) {
            if (big_n < BIG) { big_at[big_n][0] = (deadline - begun) / 1000; big_at[big_n][1] = us; }
            big_n++;
        }
        missed += late / PERIOD_NS;
        deadline += (late / PERIOD_NS + 1) * PERIOD_NS;
    }
    uint64_t lo = 0, mean = 0, hi = 0;
    if (mhz) {
        uint64_t hz = frq();
        lo = UINT64_MAX;
        for (int i = 0; i < 50; i++) {
            uint64_t a = cnt();
            uint64_t c = chain(500000);
            uint64_t d = cnt() - a;
            if (!d) d = 1;
            uint64_t m = c * hz / d / 1000000;
            if (m < lo) lo = m;
            if (m > hi) hi = m;
            mean += m;
        }
        mean /= 50;
    }
    struct utsname u;
    uname(&u);
    printf("system=linux\nphase=%s\nkernel=%s\nlevel=fifo80\ncpu=%d\nperiod_us=%llu\n", phase, u.release, cpu,
           (unsigned long long)(PERIOD_NS / 1000));
    printf("n=%llu\nmissed=%llu\nmin_ns=%llu\nmax_ns=%llu\nsum_ns=%llu\nover_10ms=%llu\n", (unsigned long long)n,
           (unsigned long long)missed, (unsigned long long)(n ? min : 0), (unsigned long long)max,
           (unsigned long long)sum, (unsigned long long)over);
    for (int i = 0; i < WORST; i++)
        if (worst[i]) printf("worst_ns=%llu\n", (unsigned long long)worst[i]);
    printf("late_over_us=%llu\nlate_n=%llu\n", (unsigned long long)(LATE_NS / 1000), (unsigned long long)late_n);
    for (uint64_t i = 0; i < late_n && i < LATE; i++)
        printf("late_at=%llu.%03llu %llu\n", (unsigned long long)(late_at[i][0] / 1000),
               (unsigned long long)(late_at[i][0] % 1000), (unsigned long long)late_at[i][1]);
    printf("big_over_us=%llu\nbig_n=%llu\n", (unsigned long long)(BIG_NS / 1000), (unsigned long long)big_n);
    for (uint64_t i = 0; i < big_n && i < BIG; i++)
        printf("big_at=%llu.%03llu %llu\n", (unsigned long long)(big_at[i][0] / 1000),
               (unsigned long long)(big_at[i][0] % 1000), (unsigned long long)big_at[i][1]);
    if (mhz) printf("cpu_mhz_under_load=%llu %llu %llu\n", (unsigned long long)lo, (unsigned long long)mean, (unsigned long long)hi);
    printf("hist=1us<1ms,10us<10ms\n");
    for (int i = 0; i < FINE; i++)
        if (fine[i]) printf("%d %u\n", i, fine[i]);
    for (int i = 0; i < COARSE; i++)
        if (coarse[i]) printf("%d %u\n", FINE + i * 10, coarse[i]);
    return 0;
}
