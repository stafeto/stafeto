/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The probe of cargo xtask timer-storm (stafeto#1944). Six ordinary programs
 * hold 32 timers each, all due at one instant, once and then with a period of
 * 1 ms. This program maps a shared file meanwhile, a call the RAM file service
 * answers after one call of the process service, counts what an ordinary
 * thread of its own runs and takes a timer of 1 ms of its own, as root at
 * SCHED_FIFO 31. Each child deletes its timers at the end. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define TIMERS 32
#define MS 1000000LL
/* The calls are made from the instant the timers are due for this long. */
#define WINDOW (500 * MS)
#define TIGHT (50 * MS)
/* The caller stops here and sleeps to the end of the window. */
#define CALLS (300 * MS)
/* The instants of the phases on CLOCK_MONOTONIC, the same in all seven programs. */
#define QUIET_AT (5000 * MS)
#define ONCE_AT (8000 * MS)
#define PERIODIC_AT (11000 * MS)
#define CHECK(cond) do { if (!(cond)) { printf("storm: check failed at line %d, errno %d: %s\n", __LINE__, errno, #cond); exit(1); } } while (0)

static long long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static struct timespec spec(long long ns) {
    struct timespec t = {ns / 1000000000LL, ns % 1000000000LL};
    return t;
}

static void sleep_until(long long when) {
    struct timespec t = spec(when);
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) != 0) {}
}

int storm_child(void) {
    sigset_t set;
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, NULL);
    timer_t id[TIMERS];
    /* The places of the timers of users other than root end before the
     * children have all theirs: the rest get EAGAIN. */
    int held = 0;
    for (int i = 0; i < TIMERS; i++) {
        struct sigevent event;
        memset(&event, 0, sizeof event);
        event.sigev_notify = SIGEV_SIGNAL;
        event.sigev_signo = SIGRTMIN + i % 4;
        if (timer_create(CLOCK_MONOTONIC, &event, &id[i]) != 0) {
            CHECK(errno == EAGAIN);
            break;
        }
        held++;
        struct itimerspec it = {spec(0), spec(ONCE_AT)};
        CHECK(timer_settime(id[i], TIMER_ABSTIME, &it, NULL) == 0);
    }
    printf("storm: child holds %d timers\n", held);
    fflush(stdout);
    /* Every signal of the instant is here 60 ms after it. */
    sleep_until(ONCE_AT + 60 * MS);
    struct timespec none = {0, 0};
    int taken = 0;
    while (taken < held && sigtimedwait(&set, NULL, &none) > 0)
        taken++;
    printf("storm: child took %d signals by 60 ms\n", taken);
    fflush(stdout);
    sleep_until(ONCE_AT + WINDOW + 300 * MS);
    for (int i = 0; i < held; i++) {
        struct itimerspec it = {spec(MS), spec(PERIODIC_AT)};
        CHECK(timer_settime(id[i], TIMER_ABSTIME, &it, NULL) == 0);
    }
    sleep_until(PERIODIC_AT + WINDOW + 300 * MS);
    for (int i = 0; i < held; i++)
        CHECK(timer_delete(id[i]) == 0);
    printf("storm: child deleted its timers\n");
    fflush(stdout);
    return 0;
}

/* The greatest lateness of the ticker since the phase last set it to 0. */
static atomic_llong latest;

/* A periodic timer of 1 ms of this program, root, taken at SCHED_FIFO 31. */
static void *tick(void *arg) {
    (void)arg;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + 5);
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGRTMIN + 5;
    timer_t id;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &id) == 0);
    long long due = now() + 10 * MS;
    struct itimerspec it = {spec(MS), spec(due)};
    CHECK(timer_settime(id, TIMER_ABSTIME, &it, NULL) == 0);
    for (;;) {
        siginfo_t info;
        CHECK(sigwaitinfo(&set, &info) == SIGRTMIN + 5);
        long long at = now(), late = at - due;
        while (due <= at)
            due += MS;
        if (late > atomic_load(&latest))
            atomic_store(&latest, late);
    }
    return NULL;
}

static atomic_ulong turns;
static atomic_int over;

static void *count(void *arg) {
    (void)arg;
    while (!atomic_load(&over))
        atomic_fetch_add(&turns, 1);
    return NULL;
}

/* One shared mapping of `fd`: one call of the RAM file service, which asks the
 * process service once. The time of the call. */
static long long mapping(int fd) {
    long long at = now();
    void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(page != MAP_FAILED);
    long long took = now() - at;
    CHECK(munmap(page, 4096) == 0);
    return took;
}

static void phase(const char *name, int fd, long long start) {
    CHECK(now() < start - 100 * MS);
    sleep_until(start - 10 * MS);
    atomic_store(&latest, 0);
    long long worst = 0;
    int calls = 0;
    /* Calls without a pause across the instant, so that one is under way when
     * the timers come due: a spent service at 32 stands above this thread. */
    while (now() < start + TIGHT) {
        long long took = mapping(fd);
        if (took > worst) worst = took;
        calls++;
    }
    while (now() < start + CALLS) {
        long long took = mapping(fd);
        if (took > worst) worst = took;
        calls++;
        sleep_until(now() + MS);
    }
    /* This thread sleeps: what the ordinary thread runs is what the process
     * service and the ticker leave it. */
    long long from = now();
    unsigned long before = atomic_load(&turns);
    sleep_until(start + WINDOW);
    unsigned long during = atomic_load(&turns) - before;
    printf("storm: %s: %d calls, worst %lld us, ordinary %lu turns per ms, ticker %lld us late\n",
           name, calls, worst / 1000, during / (unsigned long)((now() - from) / MS),
           (long long)atomic_load(&latest) / 1000);
    fflush(stdout);
}

int storm(void) {
    mkdir("/tmp", 0777);
    int fd = open("/tmp/storm", O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0 && ftruncate(fd, 4096) == 0);
    /* The ticker's signal waits for sigwaitinfo in every thread. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + 5);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, NULL) == 0);
    pthread_t counter, ticker;
    CHECK(pthread_create(&counter, NULL, count, NULL) == 0);
    struct sched_param above = {0};
    above.sched_priority = 31;
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &above) == 0);
    CHECK(pthread_create(&ticker, NULL, tick, NULL) == 0);
    phase("quiet", fd, QUIET_AT);
    phase("once", fd, ONCE_AT);
    phase("periodic", fd, PERIODIC_AT);
    /* The children delete their timers and say so. */
    sleep_until(PERIODIC_AT + WINDOW + 1500 * MS);
    atomic_store(&over, 1);
    CHECK(pthread_join(counter, NULL) == 0);
    printf("storm: over\n");
    return 0;
}
