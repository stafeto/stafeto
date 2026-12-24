/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The cost of clock_gettime (#1000), the measurement of `cargo xtask net-ntp
 * cost` alone, for the figure before the change of the time page.
 *
 *   ntp-watch cost
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SECOND 1000000000LL

static void fail(const char *what)
{
    printf("ntp-watch: %s failed: %s\n", what, strerror(errno));
    exit(1);
}

static long long read_ns(clockid_t clock)
{
    struct timespec t;
    if (clock_gettime(clock, &t) != 0)
        fail("clock_gettime");
    return t.tv_sec * SECOND + t.tv_nsec;
}

static void cost(void)
{
    enum { CALLS = 100000, ROUNDS = 5 };
    const clockid_t clocks[2] = { CLOCK_REALTIME, CLOCK_MONOTONIC };
    for (int round = 0; round < ROUNDS; round++) {
        long long per[2];
        for (int c = 0; c < 2; c++) {
            struct timespec t;
            long long began = read_ns(CLOCK_MONOTONIC);
            for (int i = 0; i < CALLS; i++)
                clock_gettime(clocks[c], &t);
            per[c] = (read_ns(CLOCK_MONOTONIC) - began) / CALLS;
        }
        printf("ntp-watch: clock_gettime realtime %lld ns monotonic %lld ns\n", per[0], per[1]);
    }
    printf("ntp-watch: cost done\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc == 2 && strcmp(argv[1], "cost") == 0)
        cost();
    else {
        printf("ntp-watch: usage\n");
        return 2;
    }
    return 0;
}
