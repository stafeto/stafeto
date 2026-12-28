/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>

/* The control loop: one step each millisecond. */
static void *control(void *arg) {
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    for (int step = 0; step < 1000; step++) {
        next.tv_nsec += 1000000;
        if (next.tv_nsec >= 1000000000) {
            next.tv_nsec -= 1000000000;
            next.tv_sec++;
        }
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        /* Read the sensors and set the outputs here. */
    }
    return arg;
}

/* Work that may wait: an ordinary thread. */
static void *logger(void *arg) {
    puts("logging");
    return arg;
}

int main(void) {
    struct sched_param high = {.sched_priority = 32};
    pthread_attr_t attr;
    pthread_t loop, log;

    if (mlockall(MCL_CURRENT | MCL_FUTURE) != 0) return 1;
    if (pthread_create(&log, NULL, logger, NULL) != 0) return 2;

    pthread_attr_init(&attr);
    /* A real-time policy needs root. */
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    pthread_attr_setschedparam(&attr, &high);
    if (pthread_create(&loop, &attr, control, NULL) != 0) return 3;
    pthread_attr_destroy(&attr);

    pthread_join(loop, NULL);
    pthread_join(log, NULL);
    return 0;
}
