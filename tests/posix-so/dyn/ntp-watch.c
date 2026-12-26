/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of CLOCK_REALTIME under its discipline (#1000), a dynamic program
 * on libc.so that `cargo xtask ntp` starts from the shell.
 *
 *   ntp-watch cost               the time of one clock_gettime
 *   ntp-watch drift SECONDS      how far REALTIME goes from MONOTONIC, and the
 *                                readings that went back
 *   ntp-watch publish SECONDS    a thread on each CPU reads REALTIME in bursts
 *                                while this one changes the rates; the readings that went
 *                                back
 *   ntp-watch phase SECONDS      the same under changes of the phase offset of
 *                                the loop, which slews at 125 000 ppm
 *   ntp-watch waits              absolute waits on a clock that runs slow end
 *                                no earlier than their time, at 1000 ppm and
 *                                at 125 000, and after a set forward the timers
 *                                end at once
 *
 * Every line begins `ntp-watch: `.
 */
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

#define SECOND 1000000000LL
/* 500 ppm in the units of timex.freq: ppm times 2^16. */
#define RATE (500L << 16)
/* The longest phase offset in ns. With ADJ_NANO and the time constant 0 the
 * loop slews it out over 4 s, at 125 000 ppm. */
#define PHASE 500000000L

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

static struct timespec spec_of(long long ns)
{
    struct timespec t = { .tv_sec = ns / SECOND, .tv_nsec = ns % SECOND };
    return t;
}

static void pause_ns(long long ns)
{
    struct timespec t = spec_of(ns);
    while (nanosleep(&t, &t) != 0 && errno == EINTR)
        ;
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

static void drift(int seconds)
{
    long long real = read_ns(CLOCK_REALTIME), mono = read_ns(CLOCK_MONOTONIC);
    long long first = real - mono, last = real, back = 0, readings = 0;
    long long until = mono + seconds * SECOND;
    while (mono < until) {
        for (int i = 0; i < 200; i++) {
            real = read_ns(CLOCK_REALTIME);
            back += real < last;
            last = real;
            readings++;
        }
        pause_ns(10000000);
        mono = read_ns(CLOCK_MONOTONIC);
    }
    real = read_ns(CLOCK_REALTIME);
    printf("ntp-watch: drift %lld us in %d s, %lld of %lld readings went back\n",
           (real - mono - first) / 1000, seconds, back, readings);
}

static volatile int done;

struct reader {
    pthread_t thread;
    long long back, crossed, deepest, made;
};

/* The latest reading either reader has told of: a reading that begins after
 * the other's was told of is no earlier. */
static long long latest;

/* Bursts of 3 ms of readings and pauses of 3 ms, so that each CPU has time for
 * the other threads of the program and of the shell. */
static void *reader(void *argument)
{
    struct reader *r = argument;
    long long last = read_ns(CLOCK_REALTIME);
    while (!done) {
        long long until = read_ns(CLOCK_MONOTONIC) + 3000000;
        while (read_ns(CLOCK_MONOTONIC) < until) {
            long long told = __atomic_load_n(&latest, __ATOMIC_ACQUIRE);
            long long now = read_ns(CLOCK_REALTIME);
            r->crossed += now < told;
            while (now > told
                   && !__atomic_compare_exchange_n(&latest, &told, now, 0, __ATOMIC_RELEASE,
                                                   __ATOMIC_ACQUIRE))
                ;
            if (now < last) {
                r->back++;
                if (last - now > r->deepest)
                    r->deepest = last - now;
            }
            last = now;
            r->made++;
        }
        pause_ns(3000000);
    }
    return 0;
}

static void rates(long freq, long correction)
{
    struct timex tx = { .modes = ADJ_FREQUENCY, .freq = freq };
    if (adjtimex(&tx) < 0)
        fail("adjtimex frequency");
    struct timeval delta = { .tv_sec = correction };
    if (adjtime(&delta, 0) != 0)
        fail("adjtime");
}

/* Starts a slew of the phase with the frequency held; 0 ends the slew and
 * leaves the loop off. */
static void phase(long offset)
{
    struct timex tx = { .modes = ADJ_STATUS | ADJ_NANO, .status = STA_PLL | STA_FREQHOLD };
    if (adjtimex(&tx) < 0)
        fail("adjtimex status");
    tx.modes = ADJ_OFFSET | ADJ_TIMECONST;
    tx.offset = offset;
    tx.constant = 0;
    if (adjtimex(&tx) < 0)
        fail("adjtimex offset");
    if (offset == 0) {
        tx.modes = ADJ_STATUS;
        tx.status = 0;
        if (adjtimex(&tx) < 0)
            fail("adjtimex status");
    }
}

/* How far REALTIME is from MONOTONIC. */
static long long apart(long long *mono)
{
    *mono = read_ns(CLOCK_MONOTONIC);
    return read_ns(CLOCK_REALTIME) - *mono;
}

/* A reader on each of the two CPUs: a thread starts on the CPU of its creator,
 * and on the lowest CPU of the process's mask when the mask leaves that one
 * out. The reader beside the clock service sees a publication only after it.
 * A change of the rates, two publications, comes `pause_us` after the one
 * before. A torn or stale record shows as a reading behind one before it, of
 * the same thread or of the other. */
static void publish(int seconds, int pause_us, int slews)
{
    struct reader readers[2] = { 0 };
    cpu_set_t all, one;
    CPU_ZERO(&all);
    CPU_SET(0, &all);
    CPU_SET(1, &all);
    for (int cpu = 0; cpu < 2; cpu++) {
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        if (sched_setaffinity(0, sizeof one, &one) != 0)
            fail("sched_setaffinity");
        if (pthread_create(&readers[cpu].thread, 0, reader, &readers[cpu]) != 0)
            fail("pthread_create");
    }
    if (sched_setaffinity(0, sizeof all, &all) != 0)
        fail("sched_setaffinity");
    long long until = read_ns(CLOCK_MONOTONIC) + seconds * SECOND;
    long changes = 0;
    long long fastest = 0;
    while (read_ns(CLOCK_MONOTONIC) < until) {
        long sign = changes % 2 == 0 ? 1 : -1;
        long long began, ended, before;
        if (slews)
            phase(sign * PHASE);
        else
            rates(sign * RATE, sign);
        changes++;
        before = apart(&began);
        pause_ns(pause_us * 1000LL);
        long long moved = apart(&ended) - before;
        long long ppm = llabs(moved) * 1000000 / (ended - began);
        if (ppm > fastest)
            fastest = ppm;
    }
    done = 1;
    for (int cpu = 0; cpu < 2; cpu++)
        pthread_join(readers[cpu].thread, 0);
    if (slews) {
        phase(0);
        printf("ntp-watch: phase slewed, fastest %lld ppm\n", fastest);
    } else {
        rates(0, 0);
    }
    long long deepest = readers[0].deepest > readers[1].deepest ? readers[0].deepest
                                                                : readers[1].deepest;
    printf("ntp-watch: %s %ld changes, %lld readings, %lld went back, deepest %lld ns, "
           "by CPU %lld and %lld, %lld behind the other CPU\n",
           slews ? "phase" : "publish", changes, readers[0].made + readers[1].made, readers[0].back + readers[1].back, deepest,
           readers[0].back, readers[1].back, readers[0].crossed + readers[1].crossed);
}

/* The waits. */

static timer_t timer;
static int descriptor = -1;
static sem_t never;
static sem_t *named;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t rwlock = PTHREAD_RWLOCK_INITIALIZER;
static mqd_t queue;
static sem_t function_ran;

static void function(union sigval value)
{
    (void)value;
    sem_post(&function_ran);
}

static int wait_sleep(const struct timespec *at)
{
    return clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, at, 0);
}

static int wait_timer(const struct timespec *at)
{
    struct itimerspec its = { .it_value = *at };
    sigset_t set;
    int sig;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    if (timer_settime(timer, TIMER_ABSTIME, &its, 0) != 0)
        return errno;
    return sigwait(&set, &sig);
}

static int wait_timerfd(const struct timespec *at)
{
    struct itimerspec its = { .it_value = *at };
    uint64_t count;
    if (timerfd_settime(descriptor, TFD_TIMER_ABSTIME, &its, 0) != 0)
        return errno;
    return read(descriptor, &count, sizeof count) == (ssize_t)sizeof count ? 0 : errno;
}

static int wait_thread_timer(const struct timespec *at)
{
    struct sigevent event = { .sigev_notify = SIGEV_THREAD, .sigev_notify_function = function };
    struct itimerspec its = { .it_value = *at };
    timer_t id;
    if (timer_create(CLOCK_REALTIME, &event, &id) != 0
        || timer_settime(id, TIMER_ABSTIME, &its, 0) != 0)
        return errno;
    while (sem_wait(&function_ran) != 0)
        ;
    timer_delete(id);
    return 0;
}

static int expired(int result)
{
    return result == ETIMEDOUT ? 0 : result ? result : -1;
}

static int wait_sem(const struct timespec *at)
{
    return expired(sem_timedwait(&never, at) == 0 ? 0 : errno);
}

static int wait_named(const struct timespec *at)
{
    return expired(sem_timedwait(named, at) == 0 ? 0 : errno);
}

static int wait_cond(const struct timespec *at)
{
    int result = 0;
    pthread_mutex_lock(&mutex);
    /* A wake before the time is the caller's to look at again. */
    while (result == 0)
        result = pthread_cond_timedwait(&cond, &mutex, at);
    pthread_mutex_unlock(&mutex);
    return expired(result);
}

static int wait_rwlock(const struct timespec *at)
{
    return expired(pthread_rwlock_timedrdlock(&rwlock, at));
}

static int wait_queue(const struct timespec *at)
{
    char message[512];
    return expired(mq_timedreceive(queue, message, sizeof message, 0, at) >= 0 ? 0 : errno);
}

static void *hold(void *unused)
{
    (void)unused;
    pthread_rwlock_wrlock(&rwlock);
    for (;;)
        pause();
}

static const struct wait {
    const char *name;
    int (*wait)(const struct timespec *);
    /* A set of the clock forward ends it at once. */
    int follows;
} WAITS[] = {
    { "nanosleep", wait_sleep, 1 },
    { "timer", wait_timer, 1 },
    { "timerfd", wait_timerfd, 1 },
    { "thread-timer", wait_thread_timer, 1 },
    { "semaphore", wait_sem, 0 },
    { "named-semaphore", wait_named, 0 },
    { "cond", wait_cond, 0 },
    { "rwlock", wait_rwlock, 0 },
    { "queue", wait_queue, 0 },
};

static void *jump(void *unused)
{
    (void)unused;
    pause_ns(SECOND);
    struct timespec t = spec_of(read_ns(CLOCK_REALTIME) + 2000 * SECOND);
    if (clock_settime(CLOCK_REALTIME, &t) != 0)
        fail("clock_settime");
    return 0;
}

static void waits(void)
{
    struct sigevent event = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1 };
    sigset_t set;
    pthread_t holder;
    int early = 0;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &set, 0);
    if (timer_create(CLOCK_REALTIME, &event, &timer) != 0)
        fail("timer_create");
    descriptor = timerfd_create(CLOCK_REALTIME, 0);
    if (descriptor < 0)
        fail("timerfd_create");
    sem_init(&never, 0, 0);
    sem_init(&function_ran, 0, 0);
    sem_unlink("/ntp-watch");
    named = sem_open("/ntp-watch", O_CREAT, 0600, 0);
    if (named == SEM_FAILED)
        fail("sem_open");
    struct mq_attr attr = { .mq_maxmsg = 1, .mq_msgsize = 512 };
    mq_unlink("/ntp-watch");
    queue = mq_open("/ntp-watch", O_CREAT | O_RDWR, 0600, &attr);
    if (queue == (mqd_t)-1)
        fail("mq_open");
    if (pthread_create(&holder, 0, hold, 0) != 0)
        fail("pthread_create");
    pause_ns(100000000);

    for (size_t i = 0; i < sizeof WAITS / sizeof WAITS[0]; i++) {
        /* 500 ppm of the frequency and 500 ppm of a correction: 1 ms a second. */
        rates(-RATE, -100);
        long long at = read_ns(CLOCK_REALTIME) + 3 * SECOND;
        struct timespec deadline = spec_of(at);
        int result = WAITS[i].wait(&deadline);
        long long late = read_ns(CLOCK_REALTIME) - at;
        if (result != 0) {
            errno = result;
            fail(WAITS[i].name);
        }
        early += late < 0;
        printf("ntp-watch: slow %s ended %lld us after its time\n", WAITS[i].name, late / 1000);
    }
    rates(0, 0);
    /* The same with a phase offset that sets the calendar back by an eighth of
     * the time: 3 s of it take 3.4 s of MONOTONIC. The calendar is put back
     * where it was after the round. */
    long long mono, lead = apart(&mono);
    for (size_t i = 0; i < sizeof WAITS / sizeof WAITS[0]; i++) {
        phase(-PHASE);
        long long began = read_ns(CLOCK_MONOTONIC);
        long long at = read_ns(CLOCK_REALTIME) + 3 * SECOND;
        struct timespec deadline = spec_of(at);
        int result = WAITS[i].wait(&deadline);
        long long late = read_ns(CLOCK_REALTIME) - at;
        long long took = read_ns(CLOCK_MONOTONIC) - began;
        if (result != 0) {
            errno = result;
            fail(WAITS[i].name);
        }
        early += late < 0 || took < 3300000000LL;
        printf("ntp-watch: slew %s ended %lld us after its time, in %lld ms\n", WAITS[i].name,
               late / 1000, took / 1000000);
    }
    phase(0);
    struct timespec restored = spec_of(read_ns(CLOCK_MONOTONIC) + lead);
    if (clock_settime(CLOCK_REALTIME, &restored) != 0)
        fail("clock_settime");
    for (size_t i = 0; i < sizeof WAITS / sizeof WAITS[0]; i++) {
        if (!WAITS[i].follows)
            continue;
        pthread_t jumper;
        long long at = read_ns(CLOCK_REALTIME) + 1000 * SECOND;
        long long began = read_ns(CLOCK_MONOTONIC);
        struct timespec deadline = spec_of(at);
        if (pthread_create(&jumper, 0, jump, 0) != 0)
            fail("pthread_create");
        int result = WAITS[i].wait(&deadline);
        long long took = read_ns(CLOCK_MONOTONIC) - began;
        pthread_join(jumper, 0);
        if (result != 0) {
            errno = result;
            fail(WAITS[i].name);
        }
        printf("ntp-watch: jump %s ended after %lld ms\n", WAITS[i].name, took / 1000000);
        early += took > 3 * SECOND;
        struct timespec back = spec_of(read_ns(CLOCK_REALTIME) - 2000 * SECOND);
        if (clock_settime(CLOCK_REALTIME, &back) != 0)
            fail("clock_settime");
    }
    printf("ntp-watch: waits done, %d wrong\n", early);
}

/* The sequence of `rand` belongs to the whole seed, and the one before any
 * `srand` is that of srand(1) (POSIX, rand). */
static void seeds(void)
{
    static const unsigned other[] = { 257, 65537, 16777217 };
    int first[4], wrong = 0;

    for (int i = 0; i < 4; i++)
        first[i] = rand();
    srand(1);
    for (int i = 0; i < 4; i++)
        wrong += rand() != first[i];
    for (int s = 0; s < 3; s++) {
        int same = 0;
        srand(other[s]);
        for (int i = 0; i < 4; i++)
            same += rand() == first[i];
        wrong += same == 4;
    }
    printf("ntp-watch: seeds done, %d wrong\n", wrong);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc == 2 && strcmp(argv[1], "cost") == 0)
        cost();
    else if (argc == 3 && strcmp(argv[1], "drift") == 0)
        drift(atoi(argv[2]));
    else if (argc == 3 && strcmp(argv[1], "publish") == 0)
        publish(atoi(argv[2]), 30000, 0);
    else if (argc == 4 && strcmp(argv[1], "publish") == 0)
        publish(atoi(argv[2]), atoi(argv[3]), 0);
    else if (argc == 3 && strcmp(argv[1], "phase") == 0)
        publish(atoi(argv[2]), 30000, 1);
    else if (argc == 2 && strcmp(argv[1], "waits") == 0)
        waits();
    else if (argc == 2 && strcmp(argv[1], "seeds") == 0)
        seeds();
    else {
        printf("ntp-watch: usage\n");
        return 2;
    }
    return 0;
}
