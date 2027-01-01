/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A control loop with a period of 1 ms beside busy ordinary work, in an
 * ordinary program run by root (docs/real-time-programs.md). A period is late
 * when the loop wakes a whole period after its deadline.
 *
 * control: the loop at SCHED_FIFO 10 beside a busy logger at SCHED_RR 32. The
 *          logger holds the loop back: without this the other rows prove
 *          nothing.
 * recipe:  main at SCHED_RR 1 before it makes a thread, the logger inherits
 *          it, the loop at SCHED_FIFO 32, after mlockall.
 * other:   the recipe beside a busy ordinary program.
 * low:     the recipe beside that program started with SCHED_RR 1.
 * apart:   the recipe beside that program, the loop on a CPU of its own
 *          (two CPUs).
 *
 * SCHED_OTHER stands below every priority of SCHED_FIFO and SCHED_RR:
 *
 * program:    the loop at SCHED_FIFO 10 beside a busy ordinary program.
 * starts:     the loop at SCHED_FIFO 10 while main starts short programs.
 * starts-low: the same with main at SCHED_RR 1 and no scheduling attributes
 *             for the program: its loader starts at the level the program gets,
 *             below the loop, so the loop at 10 is held no longer than the loop
 *             at 32: what is left is the time of the services.
 *
 * Each has a row with the loop at SCHED_FIFO 32 under the same load (program30,
 * starts30, starts-low30), and idle30 is that loop alone.
 *
 * ceiling: a program main starts, so one that begins below its top: its
 *          SCHED_OTHER thread takes the lock of the file table in a loop, a
 *          SCHED_FIFO 10 thread is busy 50 ms at a time and a SCHED_FIFO 32
 *          thread asks for the same lock. A holder of a lock of the layer
 *          stands above both, so the thread at 32 waits for no busy thread.
 *
 * calls:   an ordinary thread makes 1000 short calls of the file
 *          service alone and beside a busy ordinary thread on its CPU, then
 *          calls without end beside it. The answer to a call leaves the
 *          caller its slice, so the calls cost no slice of the other each,
 *          and the other keeps its share (stafeto#1746).
 *
 * With the arguments `loop PRIORITY PERIODS CPU` the program is that loop
 * alone, at SCHED_FIFO PRIORITY on CPU, and prints one line (cargo xtask
 * sched-load).
 *
 * With the arguments `lent SECONDS DIR COUNT` a loop and a reader, both at
 * SCHED_RR 1, run for SECONDS: the reader stats, opens and reads the files
 * DIR/0 to DIR/COUNT-1, and the program prints when the first and the last of
 * them came (cargo xtask net-try rt-lend). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* From the program's Rust side (src/main.rs). */
unsigned recipe_level(void);
_Bool recipe_signal_rows(void);
/* signal.c. */
int signal_rows(int argc, char **argv);

extern char **environ;

#define PERIOD_NS 1000000LL
#define LOOP_NS 300000000LL
#define BUSY_NS 400000000LL
/* A start takes tens of milliseconds, so a row of starts runs the loop for
 * twice as long, and proves something only with this many programs started
 * and ended meanwhile. */
#define STARTS_LOOP_NS (2 * LOOP_NS)
#define LEAST_STARTS 10

#define CHECK(cond) do { if (!(cond)) { printf("recipe: check failed at line %d: %s\n", __LINE__, #cond); exit(10 + __LINE__ % 80); } } while (0)

static long long now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void sleep_until(long long when) {
    struct timespec t = {when / 1000000000LL, when % 1000000000LL};
    CHECK(clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == 0);
}

struct busy {
    long long start;
    volatile long long end;
    volatile unsigned long turns;
    unsigned level;
    int cpu;
};

static void *busy_thread(void *arg) {
    struct busy *b = arg;
    b->level = recipe_level();
    b->cpu = sched_getcpu();
    if (b->start > now()) sleep_until(b->start);
    while (now() < b->end) b->turns++;
    return NULL;
}

struct loop {
    long long start, length;
    unsigned periods, late, very_late;
    long long longest, sum;
    unsigned level;
    int cpu;
    /* The programs main started and saw end while the loop ran. */
    unsigned starts;
    /* The mode `loop` keeps each long pause. */
    int record;
};

/* What the CPU counted about its own time (object_info CPU, the call 27 with
 * kind 15): the ticks since it started, those it slept and those in the kernel
 * for calls from EL0. */
struct cpu_times {
    unsigned long since, idle, system;
};

static struct cpu_times cpu_times(int cpu) {
    register unsigned long x0 __asm__("x0") = 0;
    register unsigned long x1 __asm__("x1") = 15;
    register unsigned long x2 __asm__("x2") = (unsigned long)cpu;
    register unsigned long x3 __asm__("x3");
    register unsigned long x4 __asm__("x4");
    register unsigned long x5 __asm__("x5");
    register unsigned long x6 __asm__("x6");
    register unsigned long x7 __asm__("x7");
    register unsigned long x8 __asm__("x8");
    register unsigned long x9 __asm__("x9");
    __asm__ volatile("svc #27" : "+r"(x0), "+r"(x1), "+r"(x2), "=r"(x3), "=r"(x4), "=r"(x5), "=r"(x6),
                     "=r"(x7), "=r"(x8), "=r"(x9) : : "memory");
    CHECK(x0 == 0);
    struct cpu_times t = {x2, x3, x4};
    return t;
}

static long long ticks_us(unsigned long ticks) {
    unsigned long hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
    return (long long)(ticks * 1000000ULL / hz);
}

/* The pauses of 3 periods or more of the mode `loop`: when it woke, how late,
 * and what its CPU counted between the wake before and this one. */
#define PAUSES 48
static struct {
    long long at, late, since, idle, system;
} pauses[PAUSES];
static unsigned pause_count;

static void *loop_thread(void *arg) {
    struct loop *l = arg;
    l->level = recipe_level();
    l->cpu = sched_getcpu();
    long long deadline = l->start, end = deadline + l->length;
    if (deadline > now()) sleep_until(deadline);
    struct cpu_times before = {0};
    if (l->record) before = cpu_times(l->cpu);
    while (deadline < end) {
        deadline += PERIOD_NS;
        sleep_until(deadline);
        long long late = now() - deadline;
        l->periods++;
        if (late >= PERIOD_NS) l->late++;
        if (late >= 3 * PERIOD_NS) l->very_late++;
        l->sum += late;
        if (late > l->longest) l->longest = late;
        if (l->record) {
            struct cpu_times t = cpu_times(l->cpu);
            if (late >= 3 * PERIOD_NS && pause_count < PAUSES) {
                pauses[pause_count].at = (deadline - l->start) / 1000000;
                pauses[pause_count].late = late / 1000;
                pauses[pause_count].since = ticks_us(t.since - before.since);
                pauses[pause_count].idle = ticks_us(t.idle - before.idle);
                pauses[pause_count].system = ticks_us(t.system - before.system);
                pause_count++;
            }
            before = t;
        }
    }
    return NULL;
}

static void start_loop(pthread_t *thread, int priority, struct loop *l) {
    pthread_attr_t attr;
    struct sched_param p = {0};
    p.sched_priority = priority;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_FIFO) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &p) == 0);
    CHECK(pthread_create(thread, &attr, loop_thread, l) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
}

/* The busy ordinary program of the rows other, low and apart. */
/* `free`: no busy logger runs beside the program, so it has to turn. */
static pid_t start_other(int policy, int priority, long long start, int free) {
    posix_spawnattr_t attr;
    struct sched_param p = {0};
    char when[32];
    snprintf(when, sizeof when, "%lld", start);
    char *argv[] = {"procs-child", "busy", when, free ? "free" : "behind", NULL};
    pid_t pid;
    p.sched_priority = priority;
    CHECK(posix_spawnattr_init(&attr) == 0);
    CHECK(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER) == 0);
    CHECK(posix_spawnattr_setschedpolicy(&attr, policy) == 0);
    CHECK(posix_spawnattr_setschedparam(&attr, &p) == 0);
    CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, &attr, argv, environ) == 0);
    CHECK(posix_spawnattr_destroy(&attr) == 0);
    return pid;
}

/* One short program with no attributes of its own, to its end. */
static void start_and_wait(void) {
    char *argv[] = {"procs-child", "quit", NULL};
    pid_t pid;
    int status = 0;
    CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
}

static void *level_thread(void *arg) {
    *(unsigned *)arg = recipe_level();
    return NULL;
}

/* The level of a new thread of `policy` and `priority`. */
static unsigned level_of(int policy, int priority) {
    pthread_attr_t attr;
    pthread_t thread;
    struct sched_param p = {0};
    unsigned level = 0;
    p.sched_priority = priority;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, policy) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &p) == 0);
    CHECK(pthread_create(&thread, &attr, level_thread, &level) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    return level;
}

/* The level of a SCHED_OTHER thread while it holds a mutex of
 * PTHREAD_PRIO_PROTECT of ceiling 32, and after it. */
static unsigned protected_level(void) {
    pthread_mutexattr_t attr;
    pthread_mutex_t mutex;
    CHECK(pthread_mutexattr_init(&attr) == 0);
    CHECK(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_PROTECT) == 0);
    CHECK(pthread_mutexattr_setprioceiling(&attr, 32) == 0);
    CHECK(pthread_mutex_init(&mutex, &attr) == 0);
    CHECK(pthread_mutex_lock(&mutex) == 0);
    unsigned held = recipe_level();
    CHECK(pthread_mutex_unlock(&mutex) == 0);
    CHECK(recipe_level() == 2);
    CHECK(pthread_mutex_destroy(&mutex) == 0);
    CHECK(pthread_mutexattr_destroy(&attr) == 0);
    return held;
}

/* The table of docs/real-time-programs.md. */
static void table(void) {
    static const int priorities[] = {1, 2, 3, 4, 10, 31, 32};
    static const unsigned levels[] = {3, 4, 5, 6, 11, 29, 30};
    CHECK(sched_get_priority_min(SCHED_FIFO) == 1 && sched_get_priority_max(SCHED_FIFO) == 32);
    for (unsigned i = 0; i < sizeof priorities / sizeof *priorities; i++) {
        unsigned fifo = level_of(SCHED_FIFO, priorities[i]), rr = level_of(SCHED_RR, priorities[i]);
        printf("recipe: priority %d: SCHED_FIFO level %u, SCHED_RR level %u\n", priorities[i], fifo, rr);
        CHECK(fifo == levels[i] && rr == levels[i]);
    }
    CHECK(level_of(SCHED_OTHER, 0) == 2);
    struct sched_param p = {0};
    p.sched_priority = 33;
    errno = 0;
    CHECK(sched_setscheduler(0, SCHED_FIFO, &p) == -1 && errno == EINVAL);
    p.sched_priority = 80;
    errno = 0;
    CHECK(sched_setscheduler(0, SCHED_FIFO, &p) == -1 && errno == EINVAL);
    printf("recipe: SCHED_OTHER level 2; priorities 33 and 80 give EINVAL\n");
}

static void use_cpus(int first, int last) {
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int c = first; c <= last; c++) CPU_SET(c, &set);
    CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
}

/* One row: the logger, the program `other` when there is one, then the loop.
 * `apart` puts the loop on CPU 1 and the rest on CPU 0; with `starting` main
 * starts short programs one after another while the load runs. */
static struct loop row(const char *name, int priority, int other, int apart, int quiet, int starting) {
    struct busy logger = {0};
    struct loop l = {0};
    pthread_t log_thread, thread;
    pid_t pid = -1;
    int status = 0;
    unsigned long wakes = 0;
    /* Every thread and program is made before the load begins: main may
     * stand behind it afterwards. */
    long long start = now() + 200000000LL;
    /* The start of the other program takes 36 to 45 ms of QEMU's own clock on one CPU. On more the clock
     * is the host's, and a loaded host stretched it to 365 ms. */
    if (other >= 0 && sysconf(_SC_NPROCESSORS_ONLN) > 1) start += 1800000000LL;
    if (apart) use_cpus(0, 0);
    if (other >= 0) pid = start_other(other, other == SCHED_OTHER ? 0 : 1, start, quiet);
    logger.start = start;
    logger.end = quiet ? start : start + BUSY_NS;
    l.start = start;
    l.length = starting ? STARTS_LOOP_NS : LOOP_NS;
    long long last = starting ? start + STARTS_LOOP_NS : start + BUSY_NS;
    CHECK(pthread_create(&log_thread, NULL, busy_thread, &logger) == 0);
    if (apart) use_cpus(1, 1);
    start_loop(&thread, priority, &l);
    if (apart) use_cpus(0, 1);
    if (starting) sleep_until(start);
    while (now() < last) {
        if (starting) {
            start_and_wait();
            if (now() < last) l.starts++;
        } else {
            sleep_until(now() + 5000000LL);
        }
        wakes++;
    }
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(pthread_join(log_thread, NULL) == 0);
    if (pid >= 0) CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    printf("recipe: %s: loop level %u cpu %d, main level %u cpu %d, logger level %u cpu %d: "
           "%u periods, %u late, %u late by 3 periods, mean %lld us, longest %lld us, main woke %lu times, logger turned %lu times, %u programs started\n",
           name, l.level, l.cpu, recipe_level(), sched_getcpu(), logger.level, logger.cpu,
           l.periods, l.late, l.very_late, l.sum / l.periods / 1000, l.longest / 1000, wakes, logger.turns, l.starts);
    CHECK(l.periods == l.length / PERIOD_NS);
    CHECK(wakes > 0 && (quiet || other >= 0 || logger.turns > 0));
    return l;
}

/* The mode `loop`: the loop alone on the main thread. */
static int alone_loop(int priority, int periods, int cpu) {
    struct loop l = {0};
    if (sysconf(_SC_NPROCESSORS_ONLN) > 1) use_cpus(cpu, cpu);
    CHECK(mlockall(MCL_CURRENT | MCL_FUTURE) == 0);
    /* A thread stays on the CPU it started on, so the loop is a thread made
     * after the affinity is set. */
    pthread_t thread;
    l.start = now() + 10000000LL;
    l.length = periods * PERIOD_NS;
    l.record = 1;
    start_loop(&thread, priority, &l);
    CHECK(pthread_join(thread, NULL) == 0);
    printf("loop: priority %d level %u cpu %d, %u periods, %u late, %u late by 3 periods, mean %lld us, longest %lld us\n",
           priority, l.level, l.cpu, l.periods, l.late, l.very_late, l.sum / l.periods / 1000, l.longest / 1000);
    for (unsigned n = 0; n < pause_count; n++)
        printf("pause: at %lld ms, late %lld us, of %lld us on the CPU since the wake before: %lld us asleep, %lld us in calls\n",
               pauses[n].at, pauses[n].late, pauses[n].since, pauses[n].idle, pauses[n].system);
    return 0;
}

#define CEILING_NS 1000000000LL
#define CEILING_SPIN_NS 50000000LL
#define CEILING_WAIT_NS 20000000LL

static volatile long long ceiling_end, ceiling_longest, ceiling_stall;
static volatile int ceiling_over;
static volatile unsigned long ceiling_turns, ceiling_passed;

static void lock_the_table(void) {
    int copy = dup(1);
    CHECK(copy >= 0 && close(copy) == 0);
}

static void *ceiling_busy(void *arg) {
    while (now() < ceiling_end) {
        long long last = now() + 2 * PERIOD_NS;
        sleep_until(last);
        /* The longest time between two looks at the clock, the wake included: more than a few
         * milliseconds is a stop of the CPU itself, for nothing above this thread runs that long. */
        if (now() - last > ceiling_stall) ceiling_stall = now() - last;
        last = now();
        /* The look that ends the spin counts as well: a stop as long as the spin always ends it. */
        for (long long until = last + CEILING_SPIN_NS, t; last < until; last = t) {
            t = now();
            if (t - last > ceiling_stall) ceiling_stall = t - last;
        }
    }
    return arg;
}

static void *ceiling_urgent(void *arg) {
    while (now() < ceiling_end) {
        sleep_until(now() + PERIOD_NS);
        unsigned long turns = ceiling_turns;
        long long from = now();
        lock_the_table();
        long long took = now() - from;
        if (took > ceiling_longest) {
            ceiling_longest = took;
            ceiling_passed = ceiling_turns - turns;
        }
        if (took >= CEILING_WAIT_NS) ceiling_over++;
    }
    return arg;
}

static pthread_t fifo_thread(void *(*body)(void *), int priority) {
    pthread_attr_t attr;
    pthread_t thread;
    struct sched_param p = {.sched_priority = priority};
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_FIFO) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &p) == 0);
    CHECK(pthread_create(&thread, &attr, body, NULL) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    return thread;
}

static int ceiling_child(void) {
    /* The busy thread sees a stop of its own CPU alone, so all three threads share one: this
     * thread started on CPU 0 (`ceiling_row`), and a real-time thread starts where its creator runs. */
    CHECK(sched_getcpu() == 0);
    ceiling_end = now() + CEILING_NS;
    pthread_t urgent = fifo_thread(ceiling_urgent, 32), busy = fifo_thread(ceiling_busy, 10);
    while (now() < ceiling_end) {
        lock_the_table();
        ceiling_turns++;
    }
    CHECK(pthread_join(urgent, NULL) == 0 && pthread_join(busy, NULL) == 0);
    printf("recipe: ceiling: a SCHED_FIFO 32 thread waited %lld us at most for a lock of the layer, %d waits over the limit, longest stop of a spin %lld us, the holder took it %lu times in the longest wait\n",
           ceiling_longest / 1000, ceiling_over, ceiling_stall / 1000, ceiling_passed);
    /* On one CPU the clock is QEMU's own and no wait may pass the limit. On more it is the host's, which
     * may stop the CPU of the three threads: one long wait is let pass when the busy thread stood still
     * for half of it at least. A holder below the busy thread waits while that one runs. */
    int stopped = sysconf(_SC_NPROCESSORS_ONLN) > 1 && ceiling_over == 1 && ceiling_stall >= ceiling_longest / 2;
    return ceiling_over == 0 || stopped ? 0 : 1;
}

/* Runs the row ceiling on CPU 0; whether it passed. The mask has to stand before the start: a thread
 * stays on the CPU it started on. */
static int ceiling_row(char *self) {
    char *argv[] = {self, "ceiling", NULL};
    pid_t child;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    use_cpus(0, 0);
    CHECK(posix_spawn(&child, "/bin/procs-child", NULL, NULL, argv, environ) == 0);
    use_cpus(0, cpus - 1);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) <= 1);
    return WEXITSTATUS(status) == 0;
}

#define CALLS 1000

static long long calls_ns(int fd, int count) {
    struct stat st;
    long long begin = now();
    for (int i = 0; i < count; i++) CHECK(fstat(fd, &st) == 0);
    return now() - begin;
}

/* The calls of `calls_row`, in a thread of its own: a thread stays on the CPU it started on. */
struct caller {
    int fd, cpu;
    long long quiet, beside, share;
};

static void *caller_thread(void *arg) {
    struct caller *c = arg;
    CHECK(sched_getcpu() == c->cpu);
    calls_ns(c->fd, CALLS);
    c->quiet = calls_ns(c->fd, CALLS);
    pthread_t t;
    struct busy b = {.start = now() + 5000000};
    b.end = b.start + 10 * CALLS * 1000000LL;
    CHECK(pthread_create(&t, NULL, busy_thread, &b) == 0);
    sleep_until(b.start + 1000000);
    c->beside = calls_ns(c->fd, CALLS);
    CHECK(b.cpu == c->cpu);
    /* Calls without end for a while, then the busy thread has the CPU for as long. */
    const long long part = 400000000LL;
    unsigned long turns = b.turns;
    long long from = now();
    while (now() - from < part) calls_ns(c->fd, 1);
    unsigned long shared = b.turns - turns;
    turns = b.turns;
    from = now();
    sleep_until(from + part);
    unsigned long alone = b.turns - turns;
    b.end = 0;
    CHECK(pthread_join(t, NULL) == 0);
    c->share = (long long)(shared * 100 / (alone ? alone : 1));
    return NULL;
}

/* The caller and the busy thread on `cpu`; the file service stands on CPU 0. */
static void calls_row(int cpu, int cpus) {
    struct caller c = {.fd = open("/tmp/recipe-calls", O_RDWR | O_CREAT, 0600), .cpu = cpu};
    CHECK(c.fd >= 0);
    use_cpus(cpu, cpu);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, caller_thread, &c) == 0);
    CHECK(pthread_join(t, NULL) == 0);
    use_cpus(0, cpus - 1);
    printf("recipe: calls: on cpu %d of %d: %d calls take %lld us alone and %lld us beside a busy thread, which keeps %lld%% beside calls without end\n",
           cpu, cpus, CALLS, c.quiet / 1000, c.beside / 1000, c.share);
    CHECK(close(c.fd) == 0 && unlink("/tmp/recipe-calls") == 0);
    if (cpus == 1) {
        CHECK(c.beside <= 3 * c.quiet + 20000000);
        CHECK(c.share >= 40);
    }
}

/* The mode `lent`: the loop of `lent` counts the time it was on the CPU, the
 * gaps under 1 ms between two readings of the clock. */
static long long lent_until;

static void *lent_loop(void *arg) {
    long long held = 0, last = now();
    while (last < lent_until) {
        long long t = now();
        if (t - last < 1000000LL) held += t - last;
        last = t;
    }
    *(long long *)arg = held;
    return NULL;
}

static int lent(int seconds, const char *dir, int count) {
    struct sched_param p = {.sched_priority = 1};
    CHECK(count > 0);
    CHECK(sched_setscheduler(0, SCHED_RR, &p) == SCHED_OTHER);
    long long from = now(), first = 0, last = 0, held = 0;
    lent_until = from + seconds * 1000000000LL;
    pthread_attr_t attr;
    pthread_t loop;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_RR) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &p) == 0);
    CHECK(pthread_create(&loop, &attr, lent_loop, &held) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    sleep_until(from + 1000000000LL);
    for (int i = 0; i < count; i++) {
        char path[128], text[32];
        struct stat st;
        CHECK(snprintf(path, sizeof path, "%s/%d", dir, i) < (int)sizeof path);
        CHECK(stat(path, &st) == 0);
        int file = open(path, O_RDONLY);
        CHECK(file >= 0);
        CHECK(read(file, text, sizeof text) > 0);
        CHECK(close(file) == 0);
        last = (now() - from) / 1000000LL;
        if (i == 0) first = last;
    }
    CHECK(pthread_join(loop, NULL) == 0);
    printf("lent: the loop held the CPU %lld ms of %d ms\n", held / 1000000LL, seconds * 1000);
    printf("lent: %d reads, the first at %lld ms, the last at %lld ms\n", count, first, last);
    return 0;
}

int main(int argc, char **argv) {
    if (recipe_signal_rows()) return signal_rows(argc, argv);
    if (argc > 4 && strcmp(argv[1], "lent") == 0) return lent(atoi(argv[2]), argv[3], atoi(argv[4]));
    if (argc > 1 && strcmp(argv[1], "ceiling") == 0) return ceiling_child();
    if (argc > 4 && strcmp(argv[1], "loop") == 0) return alone_loop(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    if (argc > 1 && strcmp(argv[1], "quit") == 0) return 0;
    if (argc > 1 && strcmp(argv[1], "busy") == 0) {
        struct busy b = {0};
        CHECK(argc > 3);
        b.start = atoll(argv[2]);
        CHECK(now() < b.start);
        b.end = b.start + BUSY_NS;
        busy_thread(&b);
        /* Behind a logger at SCHED_RR an ordinary program gets no turn on one CPU. */
        CHECK(b.turns > 0 || strcmp(argv[3], "behind") == 0);
        printf("recipe: the other program: level %u cpu %d, turned %lu times\n", b.level, b.cpu, b.turns);
        return 0;
    }
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    printf("recipe: %ld CPUs, main level %u\n", cpus, recipe_level());
    /* The system places the threads of a program on the CPUs by turns. The rows
     * are about threads that share one, so all of them stay on CPU 0; the row
     * apart, the last, uses both. */
    if (cpus > 1) use_cpus(0, 0);

    struct loop idle = row("idle", 10, -1, 0, 1, 0);
    struct loop idle30 = row("idle30", 32, -1, 0, 1, 0);
    table();
    struct sched_param above = {0}, ordinary = {0};
    above.sched_priority = 32;
    /* sched_setscheduler gives the old policy, SCHED_OTHER here, 0. */
    CHECK(sched_setscheduler(0, SCHED_RR, &above) == SCHED_OTHER);
    struct loop control = row("control", 10, -1, 0, 0, 0);
    CHECK(sched_setscheduler(0, SCHED_OTHER, &ordinary) == SCHED_RR);
    /* The load holds the loop back for most of its 400 ms. */
    CHECK(control.longest >= 100 * PERIOD_NS);
    struct loop program = row("program", 10, SCHED_OTHER, 0, 1, 0);
    struct loop program30 = row("program30", 32, SCHED_OTHER, 0, 1, 0);
    struct loop starts = row("starts", 10, -1, 0, 1, 1);
    struct loop starts30 = row("starts30", 32, -1, 0, 1, 1);

    CHECK(mlockall(MCL_CURRENT | MCL_FUTURE) == 0);
    struct sched_param p = {0};
    p.sched_priority = 1;
    CHECK(sched_setscheduler(0, SCHED_RR, &p) == 0);
    struct loop alone = row("alone", 32, -1, 0, 1, 0);
    struct loop recipe = row("recipe", 32, -1, 0, 0, 0);
    struct loop other = row("other", 32, SCHED_OTHER, 0, 0, 0);
    struct loop low = row("low", 32, SCHED_RR, 0, 0, 0);
    struct loop starts_low = row("starts-low", 10, -1, 0, 1, 1);
    struct loop starts_low30 = row("starts-low30", 32, -1, 0, 1, 1);
    if (cpus > 1) row("apart", 32, SCHED_OTHER, 1, 0, 0);
    /* One CPU runs under virtual time (cargo xtask sched-recipe): no period
     * is late by the system's own doing, and a busy ordinary program at the
     * loop's level delays it. On two CPUs time is the host's, and the rows
     * say only that the loop is never held as long as in the control row. */
    if (cpus == 1) {
        CHECK(alone.late == 0 && recipe.late == 0 && low.late == 0);
        CHECK(other.late == 0);
        CHECK(idle.late == 0 && idle30.late == 0);
        /* An ordinary program stays below the loop. */
        CHECK(program.late == 0 && program30.late == 0);
        /* The programs main starts hold the loop at 10 no longer than the loop at 32: what
         * is left is the time of the services above both. Each row has one longest delay, which
         * moves by some 0.3 ms with the times of the starts, so the bound is a period; a program
         * above the loop holds it for far longer (the row "control"). */
        CHECK(starts.late <= starts30.late + 10);
        CHECK(starts.longest <= starts30.longest + PERIOD_NS);
        CHECK(starts_low.late <= starts_low30.late + 10);
        CHECK(starts_low.longest <= starts_low30.longest + PERIOD_NS);
        CHECK(starts.starts >= LEAST_STARTS && starts30.starts >= LEAST_STARTS);
        CHECK(starts_low.starts >= LEAST_STARTS && starts_low30.starts >= LEAST_STARTS);
    } else {
        CHECK(recipe.longest < 100 * PERIOD_NS);
    }
    CHECK(sched_setscheduler(0, SCHED_OTHER, &ordinary) == SCHED_RR);
    int ceiling_held = ceiling_row(argv[0]);
    CHECK(sched_setscheduler(0, SCHED_RR, &p) == SCHED_OTHER);
    struct sched_param user = {0};
    user.sched_priority = 2;
    /* The mutex is taken as SCHED_OTHER: a real-time thread is not asked who it is. */
    struct sched_param other_policy = {0};
    CHECK(sched_setscheduler(0, SCHED_OTHER, &other_policy) == SCHED_RR);
    for (int cpu = 0; cpu < cpus; cpu++) calls_row(cpu, cpus);
    unsigned as_root = protected_level();
    printf("recipe: a mutex of ceiling 32 held by root: level %u\n", as_root);
    CHECK(as_root == 30);
    CHECK(setuid(1000) == 0);
    unsigned as_user = protected_level();
    printf("recipe: a mutex of ceiling 32 held by a user: level %u\n", as_user);
    CHECK(as_user == 2);
    errno = 0;
    CHECK(sched_setscheduler(0, SCHED_FIFO, &user) == -1 && errno == EPERM);
    printf("recipe: without root SCHED_FIFO gives EPERM\n");
    CHECK(ceiling_held);
    printf("recipe: ok\n");
    return 0;
}
