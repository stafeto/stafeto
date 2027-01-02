/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The locks of the C library in a process whose ceiling is the level of the
 * ordinary programs (#1937): a program of user 1000 runs threads on a mutex, a
 * condition variable and malloc, cancels threads, forks beside them and ends
 * with SIGABRT beside them, while programs of root spin at the same level on
 * every CPU. A program of root (ceiling 31, whose locks raise the level) does
 * the same, so the two stand beside each other: first the cost of the calls on
 * an idle system, then the longest waits beside the busy programs.
 * `cargo xtask posix-procs locks` runs it. */

#define LOCKERS 4
#define LOCK_ROUNDS 2000
#define COST_ROUNDS 20000

static pthread_mutex_t level_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t level_cond = PTHREAD_COND_INITIALIZER;
static unsigned long level_count, level_turn;
static atomic_long level_wait_us, level_malloc_us;
static atomic_int level_over;

static long level_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

static void level_longest(atomic_long *longest, long began) {
    long took = level_us() - began, seen = atomic_load(longest);
    while (took > seen && !atomic_compare_exchange_weak(longest, &seen, took)) {}
}

static void level_block(size_t size) {
    long began = level_us();
    char *block = malloc(size);
    if (block) block[0] = 1;
    free(block);
    level_longest(&level_malloc_us, began);
}

static void *level_locker(void *arg) {
    (void)arg;
    for (int i = 0; i < LOCK_ROUNDS; i++) {
        long began = level_us();
        pthread_mutex_lock(&level_mutex);
        level_longest(&level_wait_us, began);
        level_count++;
        pthread_mutex_unlock(&level_mutex);
        level_block(16 + (i % 64) * 64);
    }
    return NULL;
}

static void *level_turns(void *arg) {
    unsigned long mine = (unsigned long)arg;
    for (int i = 0; i < 200; i++) {
        pthread_mutex_lock(&level_mutex);
        while (level_turn % 2 != mine) pthread_cond_wait(&level_cond, &level_mutex);
        level_turn++;
        pthread_cond_signal(&level_cond);
        pthread_mutex_unlock(&level_mutex);
    }
    return NULL;
}

static void level_unlock(void *mutex) { pthread_mutex_unlock(mutex); }

/* Cancelled in a wait on the condition, with the mutex held by its cleanup. */
static void *level_cancelled(void *arg) {
    (void)arg;
    pthread_mutex_lock(&level_mutex);
    pthread_cleanup_push(level_unlock, &level_mutex);
    for (;;) pthread_cond_wait(&level_cond, &level_mutex);
    pthread_cleanup_pop(0);
    return NULL;
}

static void *level_churn(void *arg) {
    (void)arg;
    while (!atomic_load(&level_over)) {
        pthread_mutex_lock(&level_mutex);
        level_count++;
        pthread_mutex_unlock(&level_mutex);
        level_block(4000);
    }
    return NULL;
}

/* Nanoseconds for one pair of calls, over COST_ROUNDS of them. */
static void level_cost(const char *who) {
    long began = level_us();
    for (int i = 0; i < COST_ROUNDS; i++) {
        pthread_mutex_lock(&level_mutex);
        pthread_mutex_unlock(&level_mutex);
    }
    long mutex = level_us() - began;
    began = level_us();
    for (int i = 0; i < COST_ROUNDS; i++) {
        void *volatile block = malloc(64);
        free(block);
    }
    long heap = level_us() - began;
    printf("posix-procs: levellocks: %s: mutex pair %ld ns, malloc pair %ld ns\n", who,
           mutex * 1000 / COST_ROUNDS, heap * 1000 / COST_ROUNDS);
    fflush(stdout);
}

static const char *level_who(void) { return getuid() == 0 ? "root" : "user 1000"; }

static int level_cost_role(void) {
    level_cost(level_who());
    return 0;
}

static int level_waits_role(void) {
    expect("the ceiling of the program", level_by_syscall(), getuid() == 0 ? ALL_LEVELS : 0);
    pthread_t threads[LOCKERS];
    for (int i = 0; i < LOCKERS; i++)
        expect("a locker", pthread_create(&threads[i], NULL, level_locker, NULL), 0);
    for (int i = 0; i < LOCKERS; i++) pthread_join(threads[i], NULL);
    expect("the count under the mutex", level_count == LOCKERS * LOCK_ROUNDS, 1);

    for (int i = 0; i < 2; i++)
        pthread_create(&threads[i], NULL, level_turns, (void *)(unsigned long)i);
    for (int i = 0; i < 2; i++) pthread_join(threads[i], NULL);
    expect("the turns of the condition", level_turn == 400, 1);

    for (int i = 0; i < 20; i++) {
        pthread_t waiter;
        void *result = NULL;
        expect("a thread to cancel", pthread_create(&waiter, NULL, level_cancelled, NULL), 0);
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
        expect("the cancel", pthread_cancel(waiter), 0);
        pthread_join(waiter, &result);
        expect("the cancelled thread", result == PTHREAD_CANCELED, 1);
        expect("the mutex after the cancel", pthread_mutex_lock(&level_mutex), 0);
        pthread_mutex_unlock(&level_mutex);
    }

    for (int i = 0; i < LOCKERS; i++) pthread_create(&threads[i], NULL, level_churn, NULL);
    long fork_us = 0;
    for (int i = 0; i < 10; i++) {
        long began = level_us();
        pid_t child = fork();
        if (child == 0) {
            void *volatile block = malloc(4000);
            free(block);
            _exit(0);
        }
        long took = level_us() - began;
        if (took > fork_us) fork_us = took;
        expect("a fork beside the lockers", child > 0, 1);
        if (child > 0) reap("a fork beside the lockers", child, 0, 0);
    }
    pid_t child = fork();
    if (child == 0) {
        pthread_t beside;
        pthread_create(&beside, NULL, level_churn, NULL);
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
        abort();
    }
    if (child > 0) reap("an abort beside threads", child, 0, SIGABRT);
    atomic_store(&level_over, 1);
    for (int i = 0; i < LOCKERS; i++) pthread_join(threads[i], NULL);
    printf("posix-procs: levellocks: %s: longest wait: mutex %ld us, malloc and free %ld us, "
           "fork %ld us\n",
           level_who(), atomic_load(&level_wait_us), atomic_load(&level_malloc_us), fork_us);
    return failures ? 1 : 0;
}

/* Runs the role `name` as user `uid` in a new image and reaps it. */
static void level_as(uid_t uid, const char *name) {
    char *argv[] = {"procs-child", (char *)name, NULL};
    char *envp[] = {NULL};
    pid_t child = fork();
    if (child == 0) {
        if (uid == 0 || setuid(uid) == 0) execve("/bin/procs-child", argv, envp);
        _exit(101);
    }
    expect(name, child > 0, 1);
    if (child > 0) reap(name, child, 0, 0);
}

/* Root, in a child of the record. */
static int level_locks_role(void) {
    level_as(0, "levelcost");
    level_as(1000, "levelcost");
    level_as(0, "levelwaits");
    level_as(1000, "levelwaits");
    cpu_set_t all;
    expect("the mask", sched_getaffinity(0, sizeof all, &all), 0);
    int cpus = CPU_COUNT(&all);
    pid_t busy[CPU_SETSIZE];
    for (int i = 0; i < cpus; i++) {
        busy[i] = fork();
        if (busy[i] == 0)
            for (volatile unsigned long n = 0;; n++) {}
        expect("a busy program", busy[i] > 0, 1);
    }
    printf("posix-procs: levellocks: %d busy programs on %d CPUs\n", cpus, cpus);
    fflush(stdout);
    level_as(0, "levelwaits");
    level_as(1000, "levelwaits");
    for (int i = 0; i < cpus; i++) {
        if (busy[i] <= 0) continue;
        kill(busy[i], SIGKILL);
        reap("a busy program", busy[i], 0, SIGKILL);
    }
    return failures ? 1 : 0;
}

/* The record of `procs-locks`: a program init started cannot fork. */
static int level_locks_record(void) {
    run_role("/bin/procs-child", "levellocks", NULL);
    printf("posix-procs: levellocks: %s\n", failures ? "failed" : "done");
    fflush(stdout);
    return failures ? 1 : 42;
}

