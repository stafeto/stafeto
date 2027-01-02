/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* pthreads of relibc over the Rust POSIX layer: creation and join of a
 * full table three times, the end of joinable and detached threads under
 * signals, mutex, condition, rwlock, semaphore and barrier on four
 * threads, one waiter woken per unlock by level, deferred cancellation at
 * its points, siglongjmp out of a handler and out of sigwait, threads
 * detached after their end, and the clock service's page. */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <setjmp.h>
#include <spawn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <stdint.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

/* From the program's Rust side (src/main.rs). */
int relibc_threads_places(void);
int relibc_threads_report(unsigned long *out, int len);
void relibc_threads_collect(void);
unsigned long relibc_threads_heap(void);
int relibc_threads_set_level(int level);
long relibc_threads_realtime(long *seconds, long *nanos);
unsigned long relibc_threads_calls(void);
unsigned long relibc_threads_cancel_window(void);
int relibc_threads_ended(pthread_t thread);
unsigned relibc_threads_waiting(void);
int relibc_threads_info(pthread_t thread, int *base, int *priority);
void relibc_threads_started_hook(void (*hook)(void));
void relibc_threads_fail_next_start(void);
int relibc_threads_lazy(unsigned long *out, int len);

#define FAIL(...) do { printf("relibc-threads: " __VA_ARGS__); printf("\n"); exit(10 + __LINE__ % 80); } while (0)
#define CHECK(cond) do { if (!(cond)) FAIL("check failed at line %d: %s", __LINE__, #cond); } while (0)

static pthread_attr_t small;

static void sleep_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

/* A watchdog: ends the process if a stage hangs. */
static volatile int stage;
/* The place inside a stage of many rounds, each bounded by itself. */
static volatile int stage_round;
/* The watchdog starts with SIGUSR1 blocked; open_watchdog() lets it take the signals of the
 * process, so that every one cuts its sleep short. */
static pthread_t dog;
static volatile int dog_is_to_open, dog_open;
static void *watchdog(void *arg) {
    (void)arg;
    int last = -1, last_round = 0;
    for (;;) {
        struct timespec t = {20, 0};
        while (nanosleep(&t, &t) != 0 && errno == EINTR) {
            if (dog_is_to_open && !dog_open) {
                sigset_t usr;
                sigemptyset(&usr);
                sigaddset(&usr, SIGUSR1);
                pthread_sigmask(SIG_UNBLOCK, &usr, NULL);
                dog_open = 1;
            }
        }
        if (stage == last && stage_round == last_round) {
            printf("relibc-threads: watchdog: stage %d hangs at round %d\n", stage, stage_round);
            exit(9);
        }
        last = stage;
        last_round = stage_round;
    }
    return NULL;
}

/* A: the whole table, three times. */
static void *returns(void *arg) { return arg; }
static void table_rounds(void) {
    enum { THREADS = 63 };
    pthread_t threads[THREADS];
    unsigned long heap = 0;
    for (int round = 0; round < 3; round++) {
        /* The watchdog holds one place: 62 more fill the table. */
        int count = THREADS - 1;
        for (int i = 0; i < count; i++) {
            int status = pthread_create(&threads[i], &small, returns, (void *)(long)(i + 1));
            if (status) FAIL("round %d: create %d: %d", round, i, status);
        }
        pthread_t extra;
        CHECK(pthread_create(&extra, &small, returns, NULL) == EAGAIN);
        for (int i = 0; i < count; i++) {
            void *value;
            CHECK(pthread_join(threads[i], &value) == 0);
            CHECK(value == (void *)(long)(i + 1));
        }
        /* A join returns once relibc has the value; the thread may still be
         * between its last words and its end for the kernel, or another
         * thread's collect may be freeing its place, and POSIX promises
         * nothing about when the resources of a joined thread go. The
         * places come free soon, within a bound. */
        for (int i = 0; i < 1000; i++) {
            relibc_threads_collect();
            if (relibc_threads_places() == 2) break;
            sleep_ms(5);
        }
        if (relibc_threads_places() != 2) {
            unsigned long rep[12][3];
            int n = relibc_threads_report(&rep[0][0], 12);
            for (int k = 0; k < n; k++)
                printf("relibc-threads: place %lu flags %#lx kernel state %lu (1 ended, 2 ready, 3 running)\n",
                       rep[k][0], rep[k][1], rep[k][2]);
        }
        CHECK(relibc_threads_places() == 2);
        if (round == 0) heap = relibc_threads_heap();
        else CHECK(relibc_threads_heap() == heap);
    }
    printf("relibc-threads: table of 64 filled and emptied 3 times, heap %lu\n", heap);
}

/* B: threads end while signals come; a joiner reads a TCB that is not freed. */
static volatile int usr1;
static void count_usr1(int signal) { (void)signal; usr1++; }
static volatile int ending, stop, steps;
/* Runs until told to stop, letting the sender run (one level, FIFO). */
static void *ends_soon(void *arg) {
    while (!stop) {
        steps++;
        sched_yield();
    }
    ending = 1;
    return arg;
}
static long long now_ns(void);
/* SIGUSR1 to a thread, or to the process for a detached thread that may have ended. */
static void send_usr1(pthread_t thread, int to_process) {
    if (to_process)
        CHECK(kill(getpid(), SIGUSR1) == 0);
    else
        CHECK(pthread_kill(thread, SIGUSR1) == 0);
}
/* The sender waits for a step of the target's own loop before the next signal: nothing promises a
 * thread a step of its own between two deliveries of a signal that is sent in a tight loop, and a
 * wait for the handler alone lets the next signal come while the delivery still runs. Out of its
 * loop the target makes no step, and a signal goes every millisecond while it leaves. */
static void send_and_wait(pthread_t thread, int to_process) {
    int seen = steps;
    send_usr1(thread, to_process);
    long long deadline = now_ns() + 1000000;
    do {
        sched_yield();
    } while (steps == seen && now_ns() < deadline);
}

static void wake(int signal) { (void)signal; }
static void open_watchdog(void) {
    struct sigaction action, before;
    memset(&action, 0, sizeof action);
    action.sa_handler = wake;
    CHECK(sigaction(SIGUSR2, &action, &before) == 0);
    dog_is_to_open = 1;
    while (!dog_open) {
        CHECK(pthread_kill(dog, SIGUSR2) == 0);
        sleep_ms(1);
    }
    CHECK(sigaction(SIGUSR2, &before, NULL) == 0);
}
/* Run twice: with the watchdog closed to SIGUSR1 and then open to it. */
static void exits_under_signals(const char *takes) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = count_usr1;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    usr1 = 0;
    for (int round = 0; round < 20; round++) {
        pthread_t thread;
        ending = stop = 0;
        CHECK(pthread_create(&thread, &small, ends_soon, (void *)42L) == 0);
        for (int i = 0; i < 20; i++) send_and_wait(thread, 0);
        /* It leaves while signals keep coming, until its joiner has it. */
        stop = 1;
        while (!ending) send_and_wait(thread, 0);
        for (int i = 0; i < 50; i++) send_and_wait(thread, 0);
        void *value;
        CHECK(pthread_join(thread, &value) == 0 && value == (void *)42L);
        ending = stop = 0;
        CHECK(pthread_create(&thread, &small, ends_soon, NULL) == 0);
        CHECK(pthread_detach(thread) == 0);
        for (int i = 0; i < 20; i++) send_and_wait(thread, 0);
        /* The ID of a detached thread is dead once the thread ends (XSH 2.9.2), and another
         * thread's end may free its memory at any time after that. The signals of the leaving
         * go to the process, which the caller has blocked. With the watchdog closed the leaving
         * thread takes them while it lives, and what comes after its end waits for the unblock.
         * With the watchdog open it is earlier in the table of threads and takes them, a handler
         * and EINTR for its sleep each time: a legal program too. */
        sigset_t usr, before;
        sigemptyset(&usr);
        sigaddset(&usr, SIGUSR1);
        CHECK(pthread_sigmask(SIG_BLOCK, &usr, &before) == 0);
        stop = 1;
        while (!ending) send_and_wait(thread, 1);
        for (int i = 0; i < 50; i++) send_and_wait(thread, 1);
        CHECK(pthread_sigmask(SIG_SETMASK, &before, NULL) == 0);
    }
    /* A thread that ended and is not joined keeps its TCB while another
     * thread is made (which collects ended threads). */
    pthread_t first, second;
    CHECK(pthread_create(&first, &small, returns, (void *)77L) == 0);
    sleep_ms(20);
    CHECK(pthread_create(&second, &small, returns, (void *)78L) == 0);
    sleep_ms(20);
    pthread_t third;
    CHECK(pthread_create(&third, &small, returns, (void *)79L) == 0);
    void *value;
    CHECK(pthread_join(first, &value) == 0);
    if (value != (void *)77L) FAIL("joined a freed TCB: value %p", value);
    CHECK(pthread_join(second, &value) == 0 && value == (void *)78L);
    CHECK(pthread_join(third, &value) == 0 && value == (void *)79L);
    /* On one CPU the target runs at each yield, so each send of the first two loops is handled by
     * itself. A target on a CPU of its own takes signals that are pending together as one. */
    if (sysconf(_SC_NPROCESSORS_ONLN) == 1)
        CHECK(usr1 >= 20 * 2 * 20);
    else
        CHECK(usr1 > 0);
    printf("relibc-threads: joinable and detached threads end under signals (the process's taken by %s), %d handled\n", takes, usr1);
}

/* Measures threads that leave while another thread of the program sends SIGUSR1 as fast as it
 * can, and judges no time. Each exit gets at most 1.5 s of signals, which keeps the run bounded.
 * Returns 1 when the thread was not out of its loop by then. */
static int leave_under_tight_loop(pthread_t thread, int to_process) {
    long long deadline = now_ns() + 1500000000;
    stop = 1;
    for (int after = 0; (!ending || after++ < 50) && now_ns() < deadline;) {
        send_usr1(thread, to_process);
        sched_yield();
    }
    int outlasted = !ending;
    while (!ending) sched_yield();
    return outlasted;
}
static void exits_under_a_tight_loop(void) {
    enum { ROUNDS = 5 };
    int outlasted = 0;
    long long start = now_ns();
    for (int round = 0; round < ROUNDS; round++) {
        pthread_t thread;
        ending = stop = 0;
        CHECK(pthread_create(&thread, &small, ends_soon, (void *)42L) == 0);
        outlasted += leave_under_tight_loop(thread, 0);
        void *value;
        CHECK(pthread_join(thread, &value) == 0 && value == (void *)42L);
        ending = stop = 0;
        CHECK(pthread_create(&thread, &small, ends_soon, NULL) == 0);
        CHECK(pthread_detach(thread) == 0);
        sigset_t usr, before;
        sigemptyset(&usr);
        sigaddset(&usr, SIGUSR1);
        CHECK(pthread_sigmask(SIG_BLOCK, &usr, &before) == 0);
        outlasted += leave_under_tight_loop(thread, 1);
        CHECK(pthread_sigmask(SIG_SETMASK, &before, NULL) == 0);
    }
    long long took = now_ns() - start;
    printf("relibc-threads: exits under a tight loop of signals: %d rounds in %lld.%03lld s, %d exits outlasted the signals\n",
           ROUNDS, took / 1000000000, took / 1000000 % 1000, outlasted);
}

/* C: the objects of synchronization on four threads. */
enum { WORKERS = 4, TURNS = 25000 };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static pthread_rwlock_t table_lock = PTHREAD_RWLOCK_INITIALIZER;
static pthread_barrier_t barrier;
static sem_t tokens;
static long counter, readers_saw, produced, consumed, sem_total;
static void *worker(void *arg) {
    long me = (long)arg;
    for (int i = 0; i < TURNS; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
        if (i % 4 == 0) {
            pthread_rwlock_wrlock(&table_lock);
            readers_saw++;
            pthread_rwlock_unlock(&table_lock);
        } else {
            pthread_rwlock_rdlock(&table_lock);
            pthread_rwlock_unlock(&table_lock);
        }
        sem_post(&tokens);
        sem_wait(&tokens);
        __atomic_fetch_add(&sem_total, 1, __ATOMIC_SEQ_CST);
    }
    /* Producer and consumers on one condition. */
    if (me == 0) {
        for (int i = 0; i < 3 * 1000; i++) {
            pthread_mutex_lock(&lock);
            produced++;
            pthread_cond_signal(&changed);
            pthread_mutex_unlock(&lock);
        }
    } else {
        for (int i = 0; i < 1000; i++) {
            pthread_mutex_lock(&lock);
            while (produced == 0) pthread_cond_wait(&changed, &lock);
            produced--;
            consumed++;
            pthread_mutex_unlock(&lock);
        }
    }
    for (int i = 0; i < 100; i++) pthread_barrier_wait(&barrier);
    return NULL;
}
static void synchronization(void) {
    CHECK(pthread_barrier_init(&barrier, NULL, WORKERS) == 0);
    CHECK(sem_init(&tokens, 0, 0) == 0);
    pthread_t threads[WORKERS];
    for (long i = 0; i < WORKERS; i++)
        CHECK(pthread_create(&threads[i], &small, worker, (void *)i) == 0);
    for (int i = 0; i < WORKERS; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(counter == WORKERS * TURNS);
    CHECK(readers_saw == WORKERS * TURNS / 4);
    CHECK(sem_total == WORKERS * TURNS);
    CHECK(consumed == 3 * 1000 && produced == 0);
    printf("relibc-threads: mutex, rwlock, semaphore, condition, barrier on %d threads, %d turns\n",
           WORKERS, TURNS);
}

/* D: three waiters at levels 10, 20, 30; each unlock wakes one. */
static pthread_mutex_t contended = PTHREAD_MUTEX_INITIALIZER;
static int order[3], taken;
static volatile int waiting;
static void *waiter(void *arg) {
    int level = (int)(long)arg;
    CHECK(relibc_threads_set_level(level) == 0);
    __atomic_fetch_add(&waiting, 1, __ATOMIC_SEQ_CST);
    pthread_mutex_lock(&contended);
    order[taken++] = level;
    pthread_mutex_unlock(&contended);
    return NULL;
}
static void wake_order(void) {
    pthread_mutex_lock(&contended);
    pthread_t threads[3];
    int levels[3] = {10, 30, 20};
    for (int i = 0; i < 3; i++)
        CHECK(pthread_create(&threads[i], &small, waiter, (void *)(long)levels[i]) == 0);
    while (waiting < 3) sleep_ms(5);
    sleep_ms(20);
    pthread_mutex_unlock(&contended);
    for (int i = 0; i < 3; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    if (order[0] != 30 || order[1] != 20 || order[2] != 10)
        FAIL("wake order %d %d %d", order[0], order[1], order[2]);
    printf("relibc-threads: unlocks woke 30, 20, 10\n");
}

/* E: deferred cancellation at points, with cleanup handlers. */
static volatile int cleaned, started;
static pthread_mutex_t cancel_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t never = PTHREAD_COND_INITIALIZER;
static sem_t empty;
static void unlock_cleanup(void *arg) {
    /* The mutex is held again when a condition wait is cancelled. */
    CHECK(pthread_mutex_unlock((pthread_mutex_t *)arg) == 0);
    cleaned++;
}
static void plain_cleanup(void *arg) { (void)arg; cleaned++; }
static void *in_cond(void *arg) {
    (void)arg;
    pthread_mutex_lock(&cancel_lock);
    pthread_cleanup_push(unlock_cleanup, &cancel_lock);
    started = 1;
    for (;;) pthread_cond_wait(&never, &cancel_lock);
    pthread_cleanup_pop(0);
    return NULL;
}
static void *in_sem(void *arg) {
    (void)arg;
    pthread_cleanup_push(plain_cleanup, NULL);
    started = 1;
    for (;;) sem_wait(&empty);
    pthread_cleanup_pop(0);
    return NULL;
}
static void *in_sleep(void *arg) {
    (void)arg;
    pthread_cleanup_push(plain_cleanup, NULL);
    started = 1;
    struct timespec t = {100, 0};
    nanosleep(&t, NULL);
    pthread_cleanup_pop(0);
    return NULL;
}
static volatile long counted;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
/* Takes the gate (no cancellation point), counts, then reaches a point. */
static void *counts(void *arg) {
    (void)arg;
    pthread_mutex_lock(&gate);
    for (long i = 0; i < 3000000; i++) counted++;
    pthread_mutex_unlock(&gate);
    pthread_testcancel();
    return (void *)1L;
}
static void cancel_one(void *(*body)(void *), const char *what) {
    pthread_t thread;
    started = 0;
    int before = cleaned;
    CHECK(pthread_create(&thread, &small, body, NULL) == 0);
    while (!started) sleep_ms(1);
    sleep_ms(10);
    CHECK(pthread_cancel(thread) == 0);
    void *value;
    CHECK(pthread_join(thread, &value) == 0);
    if (value != PTHREAD_CANCELED || cleaned != before + 1)
        FAIL("cancel in %s: value %p, cleanups %d", what, value, cleaned - before);
}
static void cancellation(void) {
    CHECK(sem_init(&empty, 0, 0) == 0);
    cancel_one(in_cond, "pthread_cond_wait");
    CHECK(pthread_mutex_trylock(&cancel_lock) == 0);
    pthread_mutex_unlock(&cancel_lock);
    cancel_one(in_sem, "sem_wait");
    cancel_one(in_sleep, "nanosleep");
    pthread_t thread;
    pthread_mutex_lock(&gate);
    CHECK(pthread_create(&thread, &small, counts, NULL) == 0);
    sleep_ms(10);
    CHECK(pthread_cancel(thread) == 0);
    pthread_mutex_unlock(&gate);
    void *value;
    CHECK(pthread_join(thread, &value) == 0);
    if (value != PTHREAD_CANCELED || counted != 3000000)
        FAIL("counting thread: value %p, counted %ld", value, counted);
    printf("relibc-threads: cancelled in pthread_cond_wait, sem_wait, nanosleep; counting thread at its point\n");
}

/* F: siglongjmp out of a handler, then the signals and the layer go on. */
static sigjmp_buf back;
static volatile int jumped, handled;
static void jump_out(int signal) { (void)signal; siglongjmp(back, 1); }
static void count_handler(int signal) { (void)signal; handled++; }
static pthread_t main_thread;
/* Sends SIGUSR2 to the main thread `arg` times, one each time it sleeps. A signal of this kind
 * does not queue: one sent while another is pending is lost, which a main thread that a busy
 * host holds off the CPU for a few milliseconds makes happen. So when there are several, the
 * sender waits until the handler of the one before has run. */
/* Set by the main thread once pthread_create has stored the identifier of the thread that
 * sends: its signal makes the main thread jump, and the jump must not come before the store. */
static volatile int sender_stored;
static void *sends(void *arg) {
    while (!sender_stored) sleep_ms(1);
    for (long i = 0; i < (long)arg; i++) {
        sleep_ms(2);
        int before = handled;
        CHECK(pthread_kill(main_thread, SIGUSR2) == 0);
        if ((long)arg > 1)
            while (handled == before) sleep_ms(1);
    }
    return NULL;
}
static void long_jump(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = jump_out;
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    if (sigsetjmp(back, 1) == 0) {
        raise(SIGUSR2);
        FAIL("the handler returned");
    }
    jumped = 1;
    sigset_t mask;
    CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
    CHECK(!sigismember(&mask, SIGUSR2));
    action.sa_handler = count_handler;
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    for (int i = 0; i < 100; i++) {
        CHECK(raise(SIGUSR2) == 0);
        void *block = malloc(1000 + i);
        CHECK(block != NULL);
        free(block);
        pthread_mutex_lock(&lock);
        pthread_mutex_unlock(&lock);
    }
    CHECK(handled == 100);
    /* Through the entry of signals: another thread sends while this one
     * sleeps; the handler jumps out of the entry's frame and the sleep. */
    action.sa_handler = jump_out;
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    main_thread = pthread_self();
    /* Static: an automatic variable changed after sigsetjmp is lost. */
    static pthread_t thread;
    if (sigsetjmp(back, 1) == 0) {
        sender_stored = 0;
        CHECK(pthread_create(&thread, &small, sends, (void *)1L) == 0);
        sender_stored = 1;
        for (;;) sleep_ms(1000);
    }
    CHECK(pthread_join(thread, NULL) == 0);
    /* The jump left nanosleep's window of cancellation behind: none stays. */
    CHECK(relibc_threads_cancel_window() == 0);
    action.sa_handler = count_handler;
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    CHECK(pthread_create(&thread, &small, sends, (void *)100L) == 0);
    while (handled < 200) {
        struct timespec t = {0, 1000000};
        nanosleep(&t, NULL);
        void *block = malloc(64);
        CHECK(block != NULL);
        free(block);
    }
    CHECK(pthread_join(thread, NULL) == 0);
    printf("relibc-threads: siglongjmp out of a handler and out of an entry, then %d signals handled\n",
           handled);
}

/* H: siglongjmp out of sigwait: the handler of SIGUSR2 jumps out of a
 * sigwait for SIGUSR1; SIGUSR1, unblocked again by the jump, then comes
 * from another thread while main sleeps, with no call to the mask. */
static volatile int usr1_seen;
static void see_usr1(int signal) { (void)signal; usr1_seen++; }
static void *kills(void *arg) {
    while (!sender_stored) sleep_ms(1);
    sleep_ms(5);
    CHECK(pthread_kill(main_thread, (int)(long)arg) == 0);
    return NULL;
}
static void leave_sigwait(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = jump_out;
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    action.sa_handler = see_usr1;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    main_thread = pthread_self();
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    static pthread_t thread;
    if (sigsetjmp(back, 1) == 0) {
        CHECK(pthread_sigmask(SIG_BLOCK, &set, NULL) == 0);
        sender_stored = 0;
        CHECK(pthread_create(&thread, &small, kills, (void *)(long)SIGUSR2) == 0);
        sender_stored = 1;
        int signal;
        sigwait(&set, &signal);
        FAIL("sigwait returned %d", signal);
    }
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(relibc_threads_cancel_window() == 0);
    CHECK(pthread_create(&thread, &small, kills, (void *)(long)SIGUSR1) == 0);
    struct timespec pause = {0, 50000000};
    nanosleep(&pause, NULL);
    if (usr1_seen != 1) FAIL("SIGUSR1 after the jump out of sigwait came %d times", usr1_seen);
    CHECK(pthread_join(thread, NULL) == 0);
    printf("relibc-threads: siglongjmp out of sigwait leaves no window and no wait behind\n");
}

static int settled_places(void);

/* I: threads detached after their end give back their places. */
static void detach_after_end(void) {
    /* A thread of an earlier step may still end on another CPU. */
    int base = settled_places();
    for (int i = 0; i < 100; i++) {
        pthread_t thread;
        CHECK(pthread_create(&thread, &small, returns, NULL) == 0);
        /* The thread ends while main sleeps. */
        while (relibc_threads_ended(thread) == 0) sleep_ms(1);
        CHECK(pthread_detach(thread) == 0);
    }
    for (int i = 0; i < 1000 && relibc_threads_places() != base; i++) {
        relibc_threads_collect();
        sleep_ms(1);
    }
    if (relibc_threads_places() != base)
        FAIL("100 threads detached after their end: %d places, %d before", relibc_threads_places(), base);
    printf("relibc-threads: 100 threads detached after their end gave their places back\n");
}

/* G: CLOCK_REALTIME from the clock service's page: a thread at 20 reads it
 * while main at 30 sets the time SETTINGS times, twice each time it wakes,
 * so that the service writes both places while a read is cut; every read
 * must be whole (its time and the generation of its anchor agree), and a
 * read makes no call of the kernel. */
/* Enough settings that a torn read shows on HVF in nearly every run. */
#define SETTINGS 3000
static volatile int setting;
static volatile long torn, reads;
/* The generation before the first setting of this run: the count goes on from the boot, and an
 * earlier run in the same boot has left its settings in it. */
static long first_generation;
static void *reads_clock(void *arg) {
    (void)arg;
    CHECK(relibc_threads_set_level(20) == 0);
    while (setting) {
        long seconds, nanos;
        long generation = relibc_threads_realtime(&seconds, &nanos);
        CHECK(generation >= 0);
        /* Set number k of this run puts the calendar at k * 10^6 s. Before the first one, which a
         * reader on a CPU of its own sees, the calendar is that of before the run. */
        if (generation != first_generation && seconds / 1000000 != generation - first_generation)
            torn++;
        reads++;
    }
    return NULL;
}
static void clock_page(void) {
    pthread_t reader;
    long seconds, nanos;
    first_generation = relibc_threads_realtime(&seconds, &nanos);
    CHECK(first_generation >= 0);
    setting = 1;
    CHECK(pthread_create(&reader, &small, reads_clock, NULL) == 0);
    for (long k = 1; k <= SETTINGS; k += 2) {
        struct timespec at = {k * 1000000, 0};
        CHECK(clock_settime(CLOCK_REALTIME, &at) == 0);
        at.tv_sec += 1000000;
        CHECK(clock_settime(CLOCK_REALTIME, &at) == 0);
        struct timespec pause = {0, 200000};
        nanosleep(&pause, NULL);
    }
    setting = 0;
    CHECK(pthread_join(reader, NULL) == 0);
    /* A setting of another process in between raises the generation too, and the reads after it
     * agree with no setting of this run. */
    long settings = relibc_threads_realtime(&seconds, &nanos) - first_generation;
    if (settings != SETTINGS)
        FAIL("the clock was set %ld times during %d settings", settings, SETTINGS);
    if (torn != 0) FAIL("%ld of %ld reads of the clock page were torn", torn, reads);
    struct timespec now;
    /* The count is the process's, and the reader above may still be in the calls of its end on
     * another CPU when its joiner goes on. A read that called the kernel would add a call to
     * each of the 1000, so the reads call it when the count reaches 1000. */
    unsigned long before = relibc_threads_calls();
    for (int i = 0; i < 1000; i++) CHECK(clock_gettime(CLOCK_REALTIME, &now) == 0);
    unsigned long calls = relibc_threads_calls() - before;
    CHECK(now.tv_sec / 1000000 == SETTINGS);
    if (calls >= 1000) FAIL("1000 reads of CLOCK_REALTIME made %lu kernel calls", calls);
    printf("relibc-threads: %ld reads of the clock page during %d settings, none torn; no kernel call to read\n",
           reads, SETTINGS);
}

/* _POSIX_THREAD_ATTR_STACKADDR: a thread started with pthread_attr_setstack
 * runs on that memory and gives none of it back. The stack is a mapping of
 * the application next to a second mapping of its own: after the thread ran,
 * ended, was joined and another thread was joined (the layer collects the
 * first one then), every byte of both mappings is as the application left
 * it (an unmapped page reads back as zeros), the thread's TLS was in neither,
 * and the application can unmap both. The size is no multiple of a page, so
 * a size rounded up would reach the pattern after the end. */
#define OWN_STACK (65536 + 64)
#define GUARD_BYTES 4096
#define MAPPED (20 * 4096)
static char *own_stack;
static char *neighbour;
static int on_own_stack;
static int tls_apart;

static void *report_stack(void *arg) {
    char local = 0;
    char *at = &local;
    on_own_stack = at >= own_stack && at < own_stack + OWN_STACK;
    char *tls = (char *)&errno;
    tls_apart = !(tls >= own_stack && tls < own_stack + MAPPED) &&
                !(tls >= neighbour && tls < neighbour + 4 * 4096);
    return arg;
}

static void *report_default(void *arg) {
    return arg;
}

static void stack_address(void) {
    own_stack = mmap(NULL, MAPPED, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(own_stack != MAP_FAILED);
    neighbour = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(neighbour != MAP_FAILED);
    /* Two mappings in a row do not overlap. */
    CHECK(neighbour >= own_stack + MAPPED || neighbour + 4 * 4096 <= own_stack);
    memset(own_stack, 0x3C, 4096);
    memset(own_stack + 4096, 0x77, OWN_STACK - 8192);
    memset(own_stack + OWN_STACK, 0xA5, GUARD_BYTES);
    memset(neighbour, 0x5E, 4 * 4096);
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setstack(&attr, own_stack, OWN_STACK) == 0);
    void *got_address = NULL;
    size_t got_size = 0;
    CHECK(pthread_attr_getstack(&attr, &got_address, &got_size) == 0);
    CHECK(got_address == own_stack && got_size == OWN_STACK);
    pthread_t thread;
    CHECK(pthread_create(&thread, &attr, report_stack, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(on_own_stack == 1);
    CHECK(tls_apart == 1);
    /* Another thread, joined, so that the layer collects the first one; it
     * does so as that thread ends, after its join returned: give it time. */
    pthread_t other;
    CHECK(pthread_create(&other, NULL, report_default, NULL) == 0);
    CHECK(pthread_join(other, NULL) == 0);
    sleep_ms(100);
    for (int i = 0; i < 4096; i++)
        CHECK((unsigned char)own_stack[i] == 0x3C);
    for (int i = 0; i < GUARD_BYTES; i++)
        CHECK((unsigned char)own_stack[OWN_STACK + i] == 0xA5);
    for (int i = 0; i < 4 * 4096; i++)
        CHECK((unsigned char)neighbour[i] == 0x5E);
    /* A misaligned address or end is refused. */
    CHECK(pthread_attr_setstack(&attr, own_stack + 8, OWN_STACK) == EINVAL);
    CHECK(pthread_attr_setstack(&attr, own_stack, OWN_STACK + 8) == EINVAL);
    CHECK(munmap(own_stack, MAPPED) == 0);
    CHECK(munmap(neighbour, 4 * 4096) == 0);
    void *again = malloc(OWN_STACK);
    CHECK(again != NULL);
    memset(again, 0, OWN_STACK);
    free(again);
    printf("relibc-threads: a thread ran on the stack given to pthread_attr_setstack\n");
}

/* H: fflush(NULL) while other threads open and close streams. Main keeps a
 * memory stream with one more byte pending each round, and every round of
 * fflush(NULL) must make all of them visible, however the list of the open
 * streams changes meanwhile: a stream that closes moves the last one into
 * its place in the list, and must neither be freed under the walk nor make
 * it skip a neighbour. */
static volatile int churning;
static void *opens_and_closes(void *arg) {
    (void)arg;
    char buffer[16];
    while (churning) {
        FILE *stream = fmemopen(buffer, sizeof buffer, "w");
        if (stream == NULL) FAIL("fmemopen failed: %d", errno);
        fputc('y', stream);
        if (fclose(stream) != 0) FAIL("fclose failed");
    }
    return NULL;
}
#define FLUSH_ROUNDS 300
static void flush_all_streams(void) {
    char *text = NULL;
    size_t size = 0;
    FILE *kept = open_memstream(&text, &size);
    CHECK(kept != NULL);
    pthread_t threads[3];
    churning = 1;
    for (int i = 0; i < 3; i++)
        CHECK(pthread_create(&threads[i], &small, opens_and_closes, NULL) == 0);
    for (int round = 1; round <= FLUSH_ROUNDS; round++) {
        CHECK(fputc('x', kept) == 'x');
        CHECK(fflush(NULL) == 0);
        if (size != (size_t)round)
            FAIL("fflush(NULL) round %d left %zu bytes visible", round, size);
    }
    churning = 0;
    for (int i = 0; i < 3; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(fclose(kept) == 0);
    free(text);
    printf("relibc-threads: %d rounds of fflush(NULL) among streams that open and close ok\n", FLUSH_ROUNDS);
}


/* K: the priorities of POSIX (spec 2, 3.5): the calls of sched.h and the
 * thread attributes, then the mutex protocols against a thread that
 * computes between the holder and the waiter. The process starts at level
 * 30 (priority 32 stands there), so that priority 5, 15, 20 and 25 are the
 * levels 3, 13, 18 and 23. */
static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static void burn_until(long long deadline) {
    while (now_ns() < deadline) {}
}
static pthread_t spawn_at(int priority, void *(*body)(void *), void *arg) {
    pthread_attr_t attr;
    struct sched_param param = {.sched_priority = priority};
    int policy = -1;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setstacksize(&attr, 65536) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_FIFO) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &param) == 0);
    pthread_t thread;
    CHECK(pthread_create(&thread, &attr, body, arg) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    /* The new thread has what the attributes gave it. */
    struct sched_param got;
    CHECK(pthread_getschedparam(thread, &policy, &got) == 0);
    CHECK(policy == SCHED_FIFO && got.sched_priority == priority);
    return thread;
}

static void sched_calls(void) {
    CHECK(sched_get_priority_min(SCHED_FIFO) == 1 && sched_get_priority_max(SCHED_FIFO) == 32);
    CHECK(sched_get_priority_min(SCHED_RR) == 1 && sched_get_priority_max(SCHED_RR) == 32);
    CHECK(sched_get_priority_min(SCHED_OTHER) == 0 && sched_get_priority_max(SCHED_OTHER) == 0);
    errno = 0;
    CHECK(sched_get_priority_max(99) == -1 && errno == EINVAL);
    struct timespec quantum;
    CHECK(sched_rr_get_interval(0, &quantum) == 0 && quantum.tv_sec == 0 && quantum.tv_nsec == 4000000);
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    struct sched_param param = {.sched_priority = 32};
    CHECK(sched_setscheduler(0, SCHED_FIFO, &param) == SCHED_OTHER);
    CHECK(sched_getscheduler(0) == SCHED_FIFO);
    param.sched_priority = 0;
    CHECK(sched_getparam(0, &param) == 0 && param.sched_priority == 32);
    param.sched_priority = 33;
    errno = 0;
    CHECK(sched_setparam(0, &param) == -1 && errno == EINVAL);
    param.sched_priority = 32;
    errno = 0;
    CHECK(sched_setscheduler(0, SCHED_OTHER, &param) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(sched_getscheduler(-1) == -1 && errno == ESRCH);
    int policy;
    struct sched_param got;
    CHECK(pthread_getschedparam(pthread_self(), &policy, &got) == 0);
    CHECK(policy == SCHED_FIFO && got.sched_priority == 32);
    CHECK(pthread_setschedprio(pthread_self(), 31) == 0);
    CHECK(pthread_getschedparam(pthread_self(), &policy, &got) == 0 && got.sched_priority == 31);
    param.sched_priority = 32;
    CHECK(pthread_setschedparam(pthread_self(), SCHED_RR, &param) == 0);
    CHECK(sched_getscheduler(0) == SCHED_RR);
    CHECK(sched_setscheduler(0, SCHED_FIFO, &param) == SCHED_RR);
    printf("relibc-threads: sched_get_priority_*, sched_setscheduler, sched_getparam and pthread_setschedparam agree\n");
}

/* XSH 2.8.4: a thread whose priority is set by pthread_setschedparam goes
 * to the tail of its list, also at the same priority; pthread_setschedprio
 * at the same priority leaves it where it is. A thread of the caller's own
 * level that is ready runs at the first and not at the second. */
static volatile int equal_ran, equal_go;
static void *equal_thread(void *arg) {
    (void)arg;
    /* The creator waits for this thread to start: it gives the processor
     * back at once, to the creator, which is its equal. */
    while (!equal_go) sched_yield();
    equal_ran = 1;
    return NULL;
}
static void tail_of_the_list(void) {
    struct sched_param param = {.sched_priority = 32};
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &param) == 0);
    equal_ran = equal_go = 0;
    pthread_t t = spawn_at(32, equal_thread, NULL);
    equal_go = 1;
    CHECK(equal_ran == 0);
    CHECK(pthread_setschedprio(pthread_self(), 32) == 0);
    CHECK(equal_ran == 0);
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &param) == 0);
    CHECK(equal_ran == 1);
    CHECK(pthread_join(t, NULL) == 0);
    printf("relibc-threads: pthread_setschedparam puts the thread behind an equal one, pthread_setschedprio does not\n");
}

static pthread_mutex_t protocol_mutex[2];
static volatile int holder_has, holder_go, mid_ran, high_done, saw_mid;
static volatile long long go_at, high_got;
static void *holder(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    holder_has = 1;
    while (!holder_go) sched_yield();
    saw_mid = mid_ran;
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    return NULL;
}
static void *middle(void *arg) {
    mid_ran = 1;
    burn_until(now_ns() + (long long)(long)arg * 1000000LL);
    return NULL;
}
static void *high(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    high_got = now_ns();
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    high_done = 1;
    return NULL;
}

static void make_mutex(pthread_mutex_t *mutex, int protocol, int ceiling) {
    pthread_mutexattr_t attr;
    CHECK(pthread_mutexattr_init(&attr) == 0);
    CHECK(pthread_mutexattr_setprotocol(&attr, protocol) == 0);
    if (protocol == PTHREAD_PRIO_PROTECT) CHECK(pthread_mutexattr_setprioceiling(&attr, ceiling) == 0);
    CHECK(pthread_mutex_init(mutex, &attr) == 0);
    CHECK(pthread_mutexattr_destroy(&attr) == 0);
}

/* The holder (priority 5) has the mutex, a thread of priority 20 computes
 * for 60 ms, and a thread of priority 25 asks for the mutex. How long the
 * mutex takes to reach the last after the holder may let it go. */
static long long inversion(int protocol) {
    make_mutex(&protocol_mutex[0], protocol, 25);
    holder_has = holder_go = mid_ran = high_done = 0;
    pthread_t h = spawn_at(5, holder, NULL);
    while (!holder_has) sleep_ms(1);
    pthread_t m = spawn_at(20, middle, (void *)60L);
    pthread_t t = spawn_at(25, high, NULL);
    sleep_ms(3);
    go_at = now_ns();
    holder_go = 1;
    CHECK(pthread_join(t, NULL) == 0);
    CHECK(pthread_join(m, NULL) == 0);
    CHECK(pthread_join(h, NULL) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[0]) == 0);
    return high_got - go_at;
}

/* The holder (priority 5) has a mutex of ceiling 25: a thread of priority
 * 15 that becomes ready meanwhile does not run before the holder lets go. */
static sem_t mid_gate;
static void *gated_middle(void *arg) {
    (void)arg;
    CHECK(sem_wait(&mid_gate) == 0);
    mid_ran = 1;
    return NULL;
}
static int ceiling_held(int protocol) {
    make_mutex(&protocol_mutex[0], protocol, 25);
    holder_has = holder_go = mid_ran = saw_mid = 0;
    CHECK(sem_init(&mid_gate, 0, 0) == 0);
    pthread_t m = spawn_at(15, gated_middle, NULL);
    sleep_ms(2);
    pthread_t h = spawn_at(5, holder, NULL);
    while (!holder_has) sleep_ms(1);
    CHECK(sem_post(&mid_gate) == 0);
    sleep_ms(3);
    holder_go = 1;
    CHECK(pthread_join(h, NULL) == 0);
    CHECK(pthread_join(m, NULL) == 0);
    CHECK(sem_destroy(&mid_gate) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[0]) == 0);
    return saw_mid;
}

/* A (priority 5) has M1; B (15) has M2 and asks for M1; C (25) asks for M2;
 * D (20) computes: A has to run at C's level through B. */
static volatile int a_has, b_has;
static void *chain_a(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    a_has = 1;
    while (!holder_go) sched_yield();
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    return NULL;
}
static void *chain_b(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[1]) == 0);
    b_has = 1;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_unlock(&protocol_mutex[1]) == 0);
    return NULL;
}
static void *chain_c(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[1]) == 0);
    high_got = now_ns();
    CHECK(pthread_mutex_unlock(&protocol_mutex[1]) == 0);
    return NULL;
}
static long long chain(void) {
    make_mutex(&protocol_mutex[0], PTHREAD_PRIO_INHERIT, 0);
    make_mutex(&protocol_mutex[1], PTHREAD_PRIO_INHERIT, 0);
    a_has = b_has = holder_go = mid_ran = 0;
    pthread_t a = spawn_at(5, chain_a, NULL);
    while (!a_has) sleep_ms(1);
    pthread_t b = spawn_at(15, chain_b, NULL);
    while (!b_has) sleep_ms(1);
    pthread_t d = spawn_at(20, middle, (void *)60L);
    pthread_t c = spawn_at(25, chain_c, NULL);
    sleep_ms(3);
    go_at = now_ns();
    holder_go = 1;
    CHECK(pthread_join(c, NULL) == 0);
    CHECK(pthread_join(d, NULL) == 0);
    CHECK(pthread_join(b, NULL) == 0);
    CHECK(pthread_join(a, NULL) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[1]) == 0);
    return high_got - go_at;
}

/* Two threads that wait for each other's mutex: the one that closes the
 * cycle is told EDEADLK. */
static volatile int other_asks;
static void *other_waits(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&protocol_mutex[1]) == 0);
    other_asks = 1;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_unlock(&protocol_mutex[1]) == 0);
    return NULL;
}
static void deadlock(void) {
    make_mutex(&protocol_mutex[0], PTHREAD_PRIO_INHERIT, 0);
    make_mutex(&protocol_mutex[1], PTHREAD_PRIO_INHERIT, 0);
    other_asks = 0;
    CHECK(pthread_mutex_lock(&protocol_mutex[0]) == 0);
    pthread_t t = spawn_at(15, other_waits, NULL);
    while (!other_asks) sleep_ms(1);
    sleep_ms(3);
    CHECK(pthread_mutex_lock(&protocol_mutex[1]) == EDEADLK);
    CHECK(pthread_mutex_unlock(&protocol_mutex[0]) == 0);
    CHECK(pthread_join(t, NULL) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[0]) == 0);
    CHECK(pthread_mutex_destroy(&protocol_mutex[1]) == 0);
}

static volatile int spin_has, spin_done;
static pthread_spinlock_t spin;
static void *spin_holder(void *arg) {
    (void)arg;
    CHECK(pthread_spin_lock(&spin) == 0);
    spin_has = 1;
    burn_until(now_ns() + 2000000);
    CHECK(pthread_spin_unlock(&spin) == 0);
    return NULL;
}
static void *spin_waiter(void *arg) {
    (void)arg;
    CHECK(pthread_spin_lock(&spin) == 0);
    spin_done = 1;
    CHECK(pthread_spin_unlock(&spin) == 0);
    return NULL;
}

static volatile int async_started, async_cleaned;
static volatile unsigned long async_past;
static void async_cleanup(void *arg) { (void)arg; async_cleaned = 1; }
static void *async_busy(void *arg) {
    (void)arg;
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
    CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
    pthread_cleanup_push(async_cleanup, NULL);
    async_started = 1;
    for (;;) async_past++;
    pthread_cleanup_pop(0);
    return NULL;
}

/* pthread_mutex_setprioceiling takes the mutex at the old ceiling and
 * lets it go at the old one: a thread that does it many times keeps no
 * trace of the ceilings in its slots (it holds at most eight). */
static void *ceiling_changer(void *arg) {
    pthread_mutex_t *mutex = arg;
    int old = 0;
    for (int i = 0; i < 20; i++) {
        int next = 11 + i;
        int e = pthread_mutex_setprioceiling(mutex, next, &old);
        if (e != 0 || old != 10 + i) {
            printf("relibc-threads: setprioceiling round %d gave %d old %d\n", i, e, old);
            return (void *)1;
        }
    }
    /* And the mutex locks and unlocks at the ceiling it has. */
    if (pthread_mutex_lock(mutex) != 0 || pthread_mutex_unlock(mutex) != 0) return (void *)2;
    return NULL;
}

/* XSH pthread_mutex_lock: a thread that locks a mutex it holds deadlocks
 * with PTHREAD_MUTEX_NORMAL (the timed lock says ETIMEDOUT) and is told
 * EDEADLK with PTHREAD_MUTEX_ERRORCHECK, also with inheritance. */
static void relock_own_mutex(void) {
    pthread_mutexattr_t attr;
    pthread_mutex_t mutex;
    CHECK(pthread_mutexattr_init(&attr) == 0);
    CHECK(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) == 0);
    CHECK(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_NORMAL) == 0);
    CHECK(pthread_mutex_init(&mutex, &attr) == 0);
    CHECK(pthread_mutex_lock(&mutex) == 0);
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec += 20000000;
    if (deadline.tv_nsec >= 1000000000) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000; }
    CHECK(pthread_mutex_timedlock(&mutex, &deadline) == ETIMEDOUT);
    CHECK(pthread_mutex_unlock(&mutex) == 0);
    CHECK(pthread_mutex_destroy(&mutex) == 0);
    CHECK(pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK) == 0);
    CHECK(pthread_mutex_init(&mutex, &attr) == 0);
    CHECK(pthread_mutex_lock(&mutex) == 0);
    CHECK(pthread_mutex_lock(&mutex) == EDEADLK);
    CHECK(pthread_mutex_unlock(&mutex) == 0);
    CHECK(pthread_mutex_destroy(&mutex) == 0);
    CHECK(pthread_mutexattr_destroy(&attr) == 0);
}

/* A mutex of PTHREAD_PRIO_PROTECT may be shared between processes; one of
 * PTHREAD_PRIO_INHERIT may not (ENOTSUP, a limit of this implementation). */
static void shared_protocols(void) {
    pthread_mutexattr_t attr;
    pthread_mutex_t mutex;
    CHECK(pthread_mutexattr_init(&attr) == 0);
    CHECK(pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) == 0);
    CHECK(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_PROTECT) == 0);
    CHECK(pthread_mutexattr_setprioceiling(&attr, 20) == 0);
    CHECK(pthread_mutex_init(&mutex, &attr) == 0);
    CHECK(pthread_mutex_destroy(&mutex) == 0);
    CHECK(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) == 0);
    CHECK(pthread_mutex_init(&mutex, &attr) == ENOTSUP);
    CHECK(pthread_mutexattr_destroy(&attr) == 0);
}

/* A user without privilege: a process that does not exist is ESRCH, not
 * EPERM; a negative step of nice is EPERM; a rise by posix_spawn is EPERM;
 * a lower nice value for setpriority is EACCES. Runs last, as it
 * gives the privilege up. */
static void without_privilege(void) {
    if (geteuid() != 0) return;
    struct sched_param param = {0};
    CHECK(sched_setscheduler(0, SCHED_OTHER, &param) >= 0);
    CHECK(setuid(1000) == 0);
    errno = 0;
    CHECK(sched_getparam(99999, &param) == -1 && errno == ESRCH);
    errno = 0;
    CHECK(sched_getscheduler(99999) == -1 && errno == ESRCH);
    param.sched_priority = 5;
    errno = 0;
    CHECK(sched_setscheduler(99999, SCHED_FIFO, &param) == -1 && errno == ESRCH);
    errno = 0;
    CHECK(nice(-1) == -1 && errno == EPERM);
    errno = 0;
    CHECK(setpriority(PRIO_PROCESS, 0, -3) == -1 && errno == EACCES);
    posix_spawnattr_t spawn;
    CHECK(posix_spawnattr_init(&spawn) == 0);
    CHECK(posix_spawnattr_setflags(&spawn, POSIX_SPAWN_SETSCHEDULER) == 0);
    CHECK(posix_spawnattr_setschedpolicy(&spawn, SCHED_FIFO) == 0);
    param.sched_priority = 8;
    CHECK(posix_spawnattr_setschedparam(&spawn, &param) == 0);
    char *argv[] = {"nothing", NULL};
    char *envp[] = {NULL};
    pid_t pid;
    int spawned = posix_spawn(&pid, "/bin/nothing", NULL, &spawn, argv, envp);
    if (spawned != EPERM) FAIL("posix_spawn with SETSCHEDULER gave %d", spawned);
    CHECK(posix_spawnattr_destroy(&spawn) == 0);
    printf("relibc-threads: without privilege: ESRCH for a process that is none, EPERM for a negative nice and a rise by posix_spawn\n");
}

/* An unlock of a PRIO_INHERIT mutex wakes one waiter (#350): the first of the
 * queue, the one of the highest level. Three waiters of priorities 5, 10 and
 * 20 queue on the mutex that main holds; at the unlock two of them still
 * wait (the main thread, the highest level, keeps the processor, so none
 * has run yet), and the mutex goes to them by level: 20, 10, 5. */
static pthread_mutex_t pi_mutex;
static volatile int pi_order[3];
static volatile int pi_taken;
static void *pi_waiter(void *arg) {
    CHECK(pthread_mutex_lock(&pi_mutex) == 0);
    pi_order[pi_taken++] = (int)(long)arg;
    CHECK(pthread_mutex_unlock(&pi_mutex) == 0);
    return NULL;
}
static void pi_wakes_one(void) {
    relibc_threads_collect();
    static const int levels[3] = {5, 10, 20};
    pthread_t waiter[3];
    pi_taken = 0;
    make_mutex(&pi_mutex, PTHREAD_PRIO_INHERIT, 0);
    CHECK(pthread_mutex_lock(&pi_mutex) == 0);
    for (int i = 0; i < 3; i++) waiter[i] = spawn_at(levels[i], pi_waiter, (void *)(long)levels[i]);
    for (int i = 0; i < 2000 && relibc_threads_waiting() != 3; i++) sleep_ms(1);
    CHECK(relibc_threads_waiting() == 3);
    CHECK(pthread_mutex_unlock(&pi_mutex) == 0);
    unsigned left = relibc_threads_waiting();
    for (int i = 0; i < 3; i++) CHECK(pthread_join(waiter[i], NULL) == 0);
    CHECK(pthread_mutex_destroy(&pi_mutex) == 0);
    if (left != 2) FAIL("an unlock of a PRIO_INHERIT mutex left %u waiters, expected 2", left);
    if (pi_order[0] != 20 || pi_order[1] != 10 || pi_order[2] != 5)
        FAIL("the mutex went to %d, %d, %d", pi_order[0], pi_order[1], pi_order[2]);
    printf("relibc-threads: an unlock of a PRIO_INHERIT mutex wakes one waiter, the mutex goes by level ok\n");
}

static void priorities(void) {
    sched_calls();
    tail_of_the_list();
    /* The main thread keeps the top of the levels. */
    long long pi = inversion(PTHREAD_PRIO_INHERIT);
    long long none = inversion(PTHREAD_PRIO_NONE);
    printf("relibc-threads: the waiter of priority 25 gets the mutex %lld us after the holder may let go with inheritance, %lld us without\n",
           pi / 1000, none / 1000);
    CHECK(pi < 15000000LL);
    CHECK(none > 25000000LL);
    pi_wakes_one();
    CHECK(ceiling_held(PTHREAD_PRIO_PROTECT) == 0);
    CHECK(ceiling_held(PTHREAD_PRIO_NONE) == 1);
    printf("relibc-threads: a thread holding a mutex of ceiling 25 is not preempted by priority 15\n");
    long long through = chain();
    printf("relibc-threads: along a chain of two mutexes the last waiter gets its mutex %lld us after the first holder may let go\n",
           through / 1000);
    CHECK(through < 15000000LL);
    deadlock();
    printf("relibc-threads: a cycle of holders is told EDEADLK\n");
    /* The ceiling of a mutex is its to set, within 1 to 32. */
    pthread_mutex_t ceiling;
    make_mutex(&ceiling, PTHREAD_PRIO_PROTECT, 32);
    int old = 0;
    CHECK(pthread_mutex_getprioceiling(&ceiling, &old) == 0 && old == 32);
    CHECK(pthread_mutex_setprioceiling(&ceiling, 12, &old) == 0 && old == 32);
    CHECK(pthread_mutex_getprioceiling(&ceiling, &old) == 0 && old == 12);
    CHECK(pthread_mutex_setprioceiling(&ceiling, 33, &old) == EINVAL);
    CHECK(pthread_mutex_destroy(&ceiling) == 0);
    /* Replacing the ceiling many times leaves the slots of the thread
     * empty. */
    pthread_mutex_t replaced;
    make_mutex(&replaced, PTHREAD_PRIO_PROTECT, 10);
    pthread_t changer = spawn_at(5, ceiling_changer, &replaced);
    void *changed = (void *)9;
    CHECK(pthread_join(changer, &changed) == 0 && changed == NULL);
    CHECK(pthread_mutex_destroy(&replaced) == 0);
    relock_own_mutex();
    shared_protocols();
    printf("relibc-threads: the ceiling is replaced at the old one, a relock of an own mutex deadlocks or says EDEADLK, PROTECT may be shared\n");
    /* The holder of a spin lock below its waiter lets go: the waiter waits
     * for it where it would only spin. */
    CHECK(pthread_spin_init(&spin, PTHREAD_PROCESS_PRIVATE) == 0);
    spin_has = spin_done = 0;
    pthread_t sh = spawn_at(5, spin_holder, NULL);
    while (!spin_has) sleep_ms(1);
    pthread_t sw = spawn_at(25, spin_waiter, NULL);
    CHECK(pthread_join(sw, NULL) == 0 && spin_done);
    CHECK(pthread_join(sh, NULL) == 0);
    CHECK(pthread_spin_destroy(&spin) == 0);
    printf("relibc-threads: a spin lock held below its waiter is waited for\n");
    /* A thread that computes and makes no call, with asynchronous
     * cancellation, is cancelled at once. Its count grows before the request,
     * so it is in its loop: the wait for that has a bound of its own, since a
     * stall of the host can take the whole of one short sleep. The wait for
     * its cleanup handler has a bound too, so that a request that does not
     * reach it fails here. */
    async_started = async_cleaned = 0;
    pthread_t busy = spawn_at(15, async_busy, NULL);
    while (!async_started) sleep_ms(1);
    unsigned long counted = async_past;
    for (int i = 0; i < 1000 && async_past == counted; i++) sleep_ms(2);
    CHECK(async_past > counted);
    CHECK(pthread_cancel(busy) == 0);
    for (int i = 0; i < 1000 && !async_cleaned; i++) sleep_ms(2);
    CHECK(async_cleaned == 1);
    void *value = NULL;
    CHECK(pthread_join(busy, &value) == 0);
    CHECK(value == PTHREAD_CANCELED);
    printf("relibc-threads: a busy thread with asynchronous cancellation is cancelled\n");
    without_privilege();
}

/* K: robust mutexes. A thread that ends holding one says EOWNERDEAD to the
 * next owner, even to a thread that waits for it; an owner that unlocks
 * before pthread_mutex_consistent makes it unusable (ENOTRECOVERABLE); one
 * that repairs it first gets it back as an ordinary mutex. */
static pthread_mutex_t robust_lock;
static pthread_mutex_t robust_other;
static volatile int robust_waiter_result = -1;
static void *takes_robust(void *arg) {
    (void)arg;
    return (void *)(long)pthread_mutex_lock(&robust_lock);
}
static void *waits_robust(void *arg) {
    (void)arg;
    robust_waiter_result = pthread_mutex_lock(&robust_lock);
    if (robust_waiter_result == EOWNERDEAD) pthread_mutex_consistent(&robust_lock);
    pthread_mutex_unlock(&robust_lock);
    return NULL;
}
static void robust_mutexes(void) {
    pthread_mutexattr_t attr;
    pthread_t thread, waiter;
    void *value;
    CHECK(pthread_mutexattr_init(&attr) == 0);
    CHECK(pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST) == 0);
    CHECK(pthread_mutex_init(&robust_lock, &attr) == 0);
    CHECK(pthread_mutex_init(&robust_other, &attr) == 0);
    /* A mutex that no owner died on is an ordinary one, and consistent says EINVAL. */
    CHECK(pthread_mutex_lock(&robust_lock) == 0 && pthread_mutex_consistent(&robust_lock) == EINVAL);
    CHECK(pthread_mutex_unlock(&robust_lock) == 0);
    /* The owner ends; the next owner is told, repairs the state and goes on. */
    CHECK(pthread_create(&thread, &small, takes_robust, NULL) == 0);
    CHECK(pthread_join(thread, &value) == 0 && value == NULL);
    CHECK(pthread_mutex_lock(&robust_lock) == EOWNERDEAD);
    CHECK(pthread_mutex_trylock(&robust_lock) == EBUSY);
    CHECK(pthread_mutex_consistent(&robust_lock) == 0 && pthread_mutex_consistent(&robust_lock) == EINVAL);
    CHECK(pthread_mutex_unlock(&robust_lock) == 0);
    CHECK(pthread_mutex_lock(&robust_lock) == 0 && pthread_mutex_unlock(&robust_lock) == 0);
    /* An owner that unlocks without repairing: nobody can lock it again. */
    CHECK(pthread_create(&thread, &small, takes_robust, NULL) == 0);
    CHECK(pthread_join(thread, &value) == 0 && value == NULL);
    CHECK(pthread_mutex_lock(&robust_lock) == EOWNERDEAD);
    CHECK(pthread_mutex_unlock(&robust_lock) == 0);
    CHECK(pthread_mutex_lock(&robust_lock) == ENOTRECOVERABLE);
    CHECK(pthread_mutex_trylock(&robust_lock) == ENOTRECOVERABLE);
    CHECK(pthread_mutex_destroy(&robust_lock) == 0);
    /* A thread that waits when the owner ends is woken with EOWNERDEAD. */
    CHECK(pthread_mutex_init(&robust_lock, &attr) == 0);
    CHECK(pthread_mutex_lock(&robust_lock) == 0);
    robust_waiter_result = -1;
    CHECK(pthread_create(&waiter, &small, waits_robust, NULL) == 0);
    sleep_ms(100);
    CHECK(robust_waiter_result == -1);
    CHECK(pthread_create(&thread, &small, takes_robust, NULL) == 0);
    CHECK(pthread_mutex_unlock(&robust_lock) == 0);
    CHECK(pthread_join(thread, &value) == 0);
    CHECK(pthread_join(waiter, &value) == 0);
    CHECK(robust_waiter_result == 0 || robust_waiter_result == EOWNERDEAD);
    CHECK(pthread_mutex_lock(&robust_other) == 0 && pthread_mutex_unlock(&robust_other) == 0);
    CHECK(pthread_mutex_destroy(&robust_lock) == 0 && pthread_mutex_destroy(&robust_other) == 0);
    CHECK(pthread_mutexattr_destroy(&attr) == 0);
    printf("relibc-threads: robust mutexes: owner death, consistent, not recoverable ok\n");
}

/* A request that came while cancellation was disabled acts as soon as the
 * thread enables it with the asynchronous type, and one that came before the
 * asynchronous type acts when the thread sets it. */
static volatile int late_requested, late_passed;
static void *enables_late(void *arg) {
    int by_type = arg != NULL;
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL) == 0);
    if (!by_type) CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
    while (!late_requested) sleep_ms(1);
    if (by_type) {
        CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
        late_passed = 1;
        CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
    } else {
        late_passed = 1;
        CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
    }
    late_passed = 2;
    return NULL;
}
static void cancel_when_enabled(void) {
    for (long by_type = 0; by_type < 2; by_type++) {
        pthread_t thread;
        void *value;
        late_requested = late_passed = 0;
        CHECK(pthread_create(&thread, &small, enables_late, (void *)by_type) == 0);
        sleep_ms(20);
        CHECK(pthread_cancel(thread) == 0);
        late_requested = 1;
        CHECK(pthread_join(thread, &value) == 0);
        CHECK(value == PTHREAD_CANCELED && late_passed == 1);
    }
    printf("relibc-threads: a request acts when asynchronous cancellation is enabled ok\n");
}

/* pthread_join is a cancellation point that acts on a request pending when it
 * is called, even when its target has already ended (POSIX.1-2024 2.9.5.2);
 * the target stays joinable. */
static volatile int point_go, point_passed;
static pthread_t point_target;
static void *quick_end(void *arg) { (void)arg; return NULL; }
static void *joins_ended(void *arg) {
    (void)arg;
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, NULL) == 0);
    while (!point_go) sleep_ms(1);
    CHECK(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL) == 0);
    pthread_join(point_target, NULL);
    point_passed = 1;
    return (void *)2L;
}
static void cancel_points(void) {
    pthread_t thread;
    void *value;
    point_go = point_passed = 0;
    CHECK(pthread_create(&point_target, &small, quick_end, NULL) == 0);
    sleep_ms(20);
    CHECK(pthread_create(&thread, &small, joins_ended, NULL) == 0);
    sleep_ms(20);
    CHECK(pthread_cancel(thread) == 0);
    point_go = 1;
    CHECK(pthread_join(thread, &value) == 0);
    if (value != PTHREAD_CANCELED || point_passed != 0)
        FAIL("pthread_join of an ended thread: value %p, passed %d", value, point_passed);
    CHECK(pthread_join(point_target, &value) == 0 && value == NULL);
    printf("relibc-threads: pthread_join of an ended thread acts on a pending request ok\n");
}

/* A timed wait whose deadline lies past a whole second of CLOCK_REALTIME
 * ends at the deadline: the difference between the deadline and now, which
 * borrows a second, was a second too long. */
#include <semaphore.h>
static void at_second_end(void) {
    struct timespec now;
    do {
        clock_gettime(CLOCK_REALTIME, &now);
    } while (now.tv_nsec < 995000000L);
}
/* A wait that ends at `deadline` is over before a sleeper wakes whose own
 * deadline lies half a second later, and a host that slows the whole guest
 * makes both late alike. A wait that loses the carry of the second ends a
 * whole second late, after the sleeper. */
static volatile int later_woke;
static struct timespec later_at;
static void *sleeps_past(void *arg) {
    (void)arg;
    if (clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &later_at, NULL) == 0) later_woke = 1;
    return NULL;
}
static pthread_t sleeper_past(const struct timespec *deadline) {
    later_woke = 0;
    later_at = *deadline;
    later_at.tv_nsec = 500000000L;
    pthread_t sleeper;
    CHECK(pthread_create(&sleeper, &small, sleeps_past, NULL) == 0);
    return sleeper;
}
static void sleeper_gone(pthread_t sleeper) {
    CHECK(!later_woke);
    CHECK(pthread_cancel(sleeper) == 0);
    CHECK(pthread_join(sleeper, NULL) == 0);
}
static void timed_waits_across_a_second(void) {
    sem_t sem;
    pthread_mutex_t held = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t other = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t never = PTHREAD_COND_INITIALIZER;
    CHECK(sem_init(&sem, 0, 0) == 0);
    for (int round = 0; round < 2; round++) {
        struct timespec deadline;
        pthread_t later;
        at_second_end();
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec++;
        deadline.tv_nsec = 0;
        later = sleeper_past(&deadline);
        CHECK(sem_timedwait(&sem, &deadline) == -1 && errno == ETIMEDOUT);
        sleeper_gone(later);
        at_second_end();
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec++;
        deadline.tv_nsec = 0;
        later = sleeper_past(&deadline);
        CHECK(pthread_mutex_lock(&held) == 0);
        CHECK(pthread_mutex_timedlock(&held, &deadline) == ETIMEDOUT);
        sleeper_gone(later);
        CHECK(pthread_mutex_unlock(&held) == 0);
        at_second_end();
        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec++;
        deadline.tv_nsec = 0;
        later = sleeper_past(&deadline);
        CHECK(pthread_mutex_lock(&other) == 0);
        CHECK(pthread_cond_timedwait(&never, &other, &deadline) == ETIMEDOUT);
        sleeper_gone(later);
        CHECK(pthread_mutex_unlock(&other) == 0);
    }
    printf("relibc-threads: timed waits across a second end at their deadline ok\n");
}

/* H: a thread that lowers itself first thing really runs below its creator
 * (#370: a thread that the creator's registration woke runs on the level it
 * waited at until it blocks again, which must end with the move). `low`
 * moves itself under `mid` and spins; `mid` is below main (SCHED_OTHER) and
 * above `low`, and must get the processor, when its sleep ends, while `low` spins. */
/* Whether `done` is posted: the check is the post itself, and the deadline
 * only ends a probe in which the thread never runs. */
static int posted(sem_t *done) {
    struct timespec deadline;
    CHECK(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
    deadline.tv_sec += 10;
    return sem_timedwait(done, &deadline) == 0;
}
static sem_t lowering_done;
static volatile int lowering_stop, lowering_mid_ran, lowering_failed;
static void lower_self(int priority) {
    struct sched_param param = {.sched_priority = priority};
    if (pthread_setschedparam(pthread_self(), SCHED_RR, &param) != 0) lowering_failed = 1;
}
static void *lowering_low(void *arg) {
    (void)arg;
    lower_self(12);
    while (!lowering_stop) {}
    return NULL;
}
static void *lowering_mid(void *arg) {
    (void)arg;
    lower_self(22);
    /* Blocks and wakes at its own level while `low` spins. */
    sleep_ms(10);
    lowering_mid_ran = 1;
    CHECK(sem_post(&lowering_done) == 0);
    return NULL;
}
static void lowered_thread(void) {
    pthread_t low, mid;
    lowering_stop = lowering_mid_ran = lowering_failed = 0;
    CHECK(sem_init(&lowering_done, 0, 0) == 0);
    CHECK(pthread_create(&low, &small, lowering_low, NULL) == 0);
    CHECK(pthread_create(&mid, &small, lowering_mid, NULL) == 0);
    int ran = posted(&lowering_done) && lowering_mid_ran;
    lowering_stop = 1;
    CHECK(pthread_join(low, NULL) == 0);
    CHECK(pthread_join(mid, NULL) == 0);
    if (lowering_failed) FAIL("pthread_setschedparam of the thread itself failed");
    if (!ran) FAIL("a thread between main and a spinning thread that lowered itself did not run");
    printf("relibc-threads: a thread that lowers itself first thing runs below its creator\n");
}


/* I: the main thread works at its base level. Nothing the process did before
 * main may have lent it a higher one (the loader's and the layer's startup
 * waits ran at the level the process starts at, and the main thread would
 * keep the level of the last wake until its first receive). */
static void main_thread_at_its_base(void) {
    int base = -1, priority = -1;
    CHECK(relibc_threads_info(pthread_self(), &base, &priority) == 0);
    if (priority != base) FAIL("the main thread works at level %d, above its base %d", priority, base);
    printf("relibc-threads: the main thread works at its base level %d\n", base);
}

/* J: a thread lowered by another thread while it waits runs at its new
 * level when woken. `waiter` starts high and waits on a condition variable;
 * main lowers it under `mid` and wakes it; `mid`, which sleeps meanwhile,
 * must get the processor when its sleep ends while `waiter` spins, and the
 * kernel's view of `waiter` is its base level, with nothing lent by the
 * wake. */
static pthread_mutex_t other_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t other_cond = PTHREAD_COND_INITIALIZER;
static volatile int other_waiting, other_go, other_stop, other_mid_ran, other_failed;
static volatile int other_base, other_priority;
static sem_t other_recorded;
static void *other_waiter(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&other_mutex) == 0);
    other_waiting = 1;
    while (!other_go) pthread_cond_wait(&other_cond, &other_mutex);
    CHECK(pthread_mutex_unlock(&other_mutex) == 0);
    int base = -1, priority = -1;
    if (relibc_threads_info(pthread_self(), &base, &priority) != 0) other_failed = 1;
    other_base = base;
    other_priority = priority;
    CHECK(sem_post(&other_recorded) == 0);
    while (!other_stop) {}
    return NULL;
}
static void *other_mid(void *arg) {
    (void)arg;
    lower_self(22);
    sleep_ms(10);
    other_mid_ran = 1;
    CHECK(sem_post(&lowering_done) == 0);
    return NULL;
}
static void lowered_by_another_thread(void) {
    pthread_t waiter, mid;
    struct sched_param param = {.sched_priority = 12};
    other_waiting = other_go = other_stop = other_mid_ran = other_failed = 0;
    other_base = other_priority = -1;
    CHECK(sem_init(&lowering_done, 0, 0) == 0 && sem_init(&other_recorded, 0, 0) == 0);
    waiter = spawn_at(25, other_waiter, NULL);
    while (!other_waiting) sleep_ms(1);
    sleep_ms(5);
    CHECK(pthread_create(&mid, &small, other_mid, NULL) == 0);
    CHECK(pthread_setschedparam(waiter, SCHED_RR, &param) == 0);
    CHECK(pthread_mutex_lock(&other_mutex) == 0);
    other_go = 1;
    CHECK(pthread_cond_signal(&other_cond) == 0);
    CHECK(pthread_mutex_unlock(&other_mutex) == 0);
    int ran = posted(&lowering_done) && other_mid_ran;
    CHECK(posted(&other_recorded));
    int base = other_base, priority = other_priority;
    other_stop = 1;
    CHECK(pthread_join(waiter, NULL) == 0);
    CHECK(pthread_join(mid, NULL) == 0);
    if (other_failed) FAIL("the kernel's view of a lowered thread could not be read");
    if (!ran) FAIL("a thread between main and a spinning thread that another thread lowered did not run");
    if (priority != base) FAIL("a thread lowered by another thread works at level %d after its wake, above its base %d", priority, base);
    printf("relibc-threads: a thread lowered by another thread runs at its new level when woken\n");
}

/* K: the timer of a thread follows its level. `sleeper` starts at 12 and
 * waits on a condition variable; main raises it to 28 and wakes it; it
 * sleeps 2 ms while `spinner` (20) spins. Its timer fires at the level of
 * its slot: made at 12, it would wait for the spinner for good. */
static pthread_mutex_t follow_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t follow_cond = PTHREAD_COND_INITIALIZER;
static volatile int follow_waiting, follow_go, follow_stop, follow_done;
static void *follow_sleeper(void *arg) {
    (void)arg;
    CHECK(pthread_mutex_lock(&follow_mutex) == 0);
    follow_waiting = 1;
    while (!follow_go) pthread_cond_wait(&follow_cond, &follow_mutex);
    CHECK(pthread_mutex_unlock(&follow_mutex) == 0);
    sleep_ms(2);
    follow_done = 1;
    CHECK(sem_post(&lowering_done) == 0);
    return NULL;
}
static void *follow_spinner(void *arg) {
    (void)arg;
    while (!follow_stop) {}
    return NULL;
}
static void timer_follows_the_level(void) {
    struct sched_param param = {.sched_priority = 28};
    follow_waiting = follow_go = follow_stop = follow_done = 0;
    CHECK(sem_init(&lowering_done, 0, 0) == 0);
    pthread_t sleeper = spawn_at(12, follow_sleeper, NULL);
    while (!follow_waiting) sleep_ms(1);
    sleep_ms(5);
    CHECK(pthread_setschedparam(sleeper, SCHED_RR, &param) == 0);
    pthread_t spinner = spawn_at(20, follow_spinner, NULL);
    CHECK(pthread_mutex_lock(&follow_mutex) == 0);
    follow_go = 1;
    CHECK(pthread_cond_signal(&follow_cond) == 0);
    CHECK(pthread_mutex_unlock(&follow_mutex) == 0);
    int done = posted(&lowering_done) && follow_done;
    follow_stop = 1;
    CHECK(pthread_join(spinner, NULL) == 0);
    CHECK(pthread_join(sleeper, NULL) == 0);
    if (!done) FAIL("a sleep of a thread that another thread raised did not end while a thread below it spun");
    printf("relibc-threads: the timer of a thread that another thread raised fires at its new level\n");
}

/* L: a handler that sleeps while a thread waits for a signal with a deadline
 * must not take the deadline away. `waiter` sits in sigtimedwait (300 ms) on
 * SIGUSR2 at level 12; main moves it to level 14, so that its timer is made
 * again by the next wait of its own, and sends it SIGUSR1, whose handler
 * sleeps. The wait goes on with its deadline and ends with EAGAIN. */
static volatile int deadline_done, deadline_result, deadline_handled;
static void deadline_handler(int sig) {
    (void)sig;
    sleep_ms(1);
    deadline_handled = 1;
}
static void *deadline_waiter(void *arg) {
    (void)arg;
    sigset_t set;
    struct timespec limit = {0, 300000000L};
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, NULL) == 0);
    deadline_result = sigtimedwait(&set, NULL, &limit) < 0 ? errno : 0;
    deadline_done = 1;
    return NULL;
}
static void handler_keeps_the_deadline(void) {
    struct sigaction action;
    struct sched_param param = {.sched_priority = 14};
    memset(&action, 0, sizeof action);
    action.sa_handler = deadline_handler;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    deadline_done = deadline_result = deadline_handled = 0;
    pthread_t waiter = spawn_at(12, deadline_waiter, NULL);
    sleep_ms(30);
    CHECK(pthread_setschedparam(waiter, SCHED_RR, &param) == 0);
    CHECK(pthread_kill(waiter, SIGUSR1) == 0);
    sleep_ms(1500);
    if (!deadline_done) FAIL("a wait with a deadline lost it when a handler slept");
    CHECK(pthread_join(waiter, NULL) == 0);
    CHECK(deadline_handled == 1 && deadline_result == EAGAIN);
    printf("relibc-threads: a handler that sleeps leaves the deadline of the wait it interrupted\n");
}

/* M: pthread_create waits for nothing of the new thread (spec 2, 3.5, the
 * decision on #752, 5.1). The creator enters the thread in relibc's table
 * and runs it; the new thread's level is no part of the creator's time.
 * First half: the creator works at level 30, a thread at level 20 spins on
 * the same processor, and the new thread is at level 10. Before the change
 * the creator waited for the new thread to set itself up, and that thread
 * could not run below the spinner for as long as it spun (2 s here).
 * Second half: the creator is at level 10, the new thread at 30, and a
 * thread at 20 starts to spin when the new thread has set itself up (the
 * probe hook of the layer). Before the change the new thread waited for the
 * creator to register it, and the creator could not run below the spinner. */
#define SPIN_LIMIT_NS 2000000000LL
/* A creator or a new thread that waits behind the spinner waits for all of
 * SPIN_LIMIT_NS; half of it separates that from a host that holds the guest
 * back for a while. */
#define BEHIND_SPINNER_NS (SPIN_LIMIT_NS / 2)
static volatile int spin_stop;
static sem_t spin_sem;
static long long spin_end;
static void *spinner_waits(void *arg) {
    (void)arg;
    while (sem_wait(&spin_sem) != 0 && errno == EINTR) {}
    spin_end = now_ns() + SPIN_LIMIT_NS;
    while (!spin_stop && now_ns() < spin_end) {}
    return NULL;
}
static void *idle_child(void *arg) { return arg; }
static void spawn_spinner(pthread_t *thread) {
    spin_stop = 0;
    CHECK(sem_init(&spin_sem, 0, 0) == 0);
    *thread = spawn_at(22, spinner_waits, NULL);
}
static void explicit_attr(pthread_attr_t *attr, int priority) {
    struct sched_param param = {.sched_priority = priority};
    CHECK(pthread_attr_init(attr) == 0);
    CHECK(pthread_attr_setstacksize(attr, 65536) == 0);
    CHECK(pthread_attr_setinheritsched(attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(attr, SCHED_FIFO) == 0);
    CHECK(pthread_attr_setschedparam(attr, &param) == 0);
}

/* The time pthread_create takes in the creator (main, level 30) for a new
 * thread at level 10, with a spinner at 20 on the processor. */
static long long create_below(void) {
    pthread_t spinner, child;
    pthread_attr_t attr;
    spawn_spinner(&spinner);
    CHECK(sem_post(&spin_sem) == 0);
    sleep_ms(5);
    explicit_attr(&attr, 12);
    long long begin = now_ns();
    CHECK(pthread_create(&child, &attr, idle_child, NULL) == 0);
    long long took = now_ns() - begin;
    spin_stop = 1;
    CHECK(pthread_attr_destroy(&attr) == 0);
    CHECK(pthread_join(spinner, NULL) == 0);
    CHECK(sem_destroy(&spin_sem) == 0);
    CHECK(pthread_join(child, NULL) == 0);
    return took;
}

static volatile int hook_armed;
/* Runs in each new thread once its TCB is set up; the one the creator
 * armed it for releases the spinner. */
static void release_spinner(void) {
    if (hook_armed) {
        hook_armed = 0;
        sem_post(&spin_sem);
    }
}
static volatile long long first_line_ns, create_begin_ns;
static void *first_line(void *arg) {
    (void)arg;
    first_line_ns = now_ns();
    spin_stop = 1;
    return NULL;
}
static void *creates_above(void *arg) {
    (void)arg;
    pthread_t child;
    pthread_attr_t attr;
    explicit_attr(&attr, 32);
    hook_armed = 1;
    create_begin_ns = now_ns();
    CHECK(pthread_create(&child, &attr, first_line, NULL) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    CHECK(pthread_join(child, NULL) == 0);
    return NULL;
}
/* From the call of pthread_create at level 10 to the first line of a new
 * thread at level 30, with the spinner released when the new thread has set
 * itself up. */
static long long first_line_above(void) {
    pthread_t spinner, creator;
    spawn_spinner(&spinner);
    first_line_ns = create_begin_ns = 0;
    relibc_threads_started_hook(release_spinner);
    creator = spawn_at(12, creates_above, NULL);
    CHECK(pthread_join(creator, NULL) == 0);
    relibc_threads_started_hook(NULL);
    CHECK(pthread_join(spinner, NULL) == 0);
    CHECK(sem_destroy(&spin_sem) == 0);
    CHECK(first_line_ns != 0);
    return first_line_ns - create_begin_ns;
}

/* A start the layer refuses (the probe feature of the layer) is EAGAIN, the
 * places of the table and the entry of the thread go, and the next creation
 * works. */
static void *never_runs(void *arg) { (void)arg; FAIL("a thread whose start was refused ran"); return NULL; }
/* The places the table holds once what ended has been collected. */
static int settled_places(void) {
    int last = -1, same = 0;
    for (int i = 0; i < 1000 && same < 3; i++) {
        relibc_threads_collect();
        int now = relibc_threads_places();
        same = now == last ? same + 1 : 0;
        last = now;
        sleep_ms(5);
    }
    return last;
}
static void refused_start(void) {
    pthread_t thread;
    int places = settled_places();
    relibc_threads_fail_next_start();
    CHECK(pthread_create(&thread, &small, never_runs, NULL) == EAGAIN);
    CHECK(settled_places() == places);
    CHECK(pthread_create(&thread, &small, idle_child, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(settled_places() == places);
    printf("relibc-threads: a refused start of a thread is EAGAIN and leaves no place behind ok\n");
}

/* Many more threads than the table has places, detached and joined, with
 * and without timers whose notice is a thread; and a timer that fires every
 * 200 us, whose notice threads must not pile up (a thread is made for each
 * expiry, and the timer's helper can make them faster than they run). Then a
 * timer and a thread are made, and the places are back at their start. */
static volatile int notices_run;
static void notice_function(union sigval value) { (void)value; notices_run++; }
static void *detached_body(void *arg) { return arg; }
static void many_threads_and_timers(void) {
    int start = settled_places();
    pthread_attr_t detached;
    CHECK(pthread_attr_init(&detached) == 0);
    CHECK(pthread_attr_setstacksize(&detached, 65536) == 0);
    CHECK(pthread_attr_setdetachstate(&detached, PTHREAD_CREATE_DETACHED) == 0);
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = notice_function;
    /* Each pass of both loops is a step the watchdog sees. */
    for (int i = 0; i < 300; i++) {
        stage_round = i + 1;
        pthread_t thread;
        int status;
        while ((status = pthread_create(&thread, i % 2 ? &detached : &small, detached_body, NULL)) == EAGAIN)
            relibc_threads_collect();
        CHECK(status == 0);
        if (i % 2 == 0) CHECK(pthread_join(thread, NULL) == 0);
        if (i % 3 == 0) {
            timer_t timer;
            CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
            CHECK(timer_delete(timer) == 0);
        }
    }
    CHECK(pthread_attr_destroy(&detached) == 0);
    CHECK(settled_places() == start);
    /* A timer that fires all the time. */
    timer_t fast;
    struct itimerspec rapid = {{0, 200000}, {0, 200000}};
    int peak = 0;
    notices_run = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &fast) == 0);
    CHECK(timer_settime(fast, 0, &rapid, NULL) == 0);
    for (int i = 0; i < 100; i++) {
        stage_round = 300 + i + 1;
        sleep_ms(1);
        int places = relibc_threads_places();
        if (places > peak) peak = places;
    }
    CHECK(timer_delete(fast) == 0);
    int ran = notices_run;
    printf("relibc-threads: a timer of 200 us made %d notices in 100 ms and the table held at most %d places over its %d\n", ran, peak, start);
    if (peak > start + 1 + 1 + 2) FAIL("the notice threads of one timer piled up to %d places over %d", peak, start);
    CHECK(ran > 0);
    CHECK(settled_places() == start);
    timer_t after;
    pthread_t thread;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &after) == 0);
    CHECK(timer_delete(after) == 0);
    CHECK(pthread_create(&thread, &small, detached_body, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(settled_places() == start);
    printf("relibc-threads: 300 threads and 100 timers over a table of 64 places, then a timer and a thread, and the places are back ok\n");
}

/* The notices of one timer: in order, one at a time, with the expiries that
 * came meanwhile as the overrun of the next; and a notice that ends with
 * pthread_exit or is cancelled leaves the timer able to give the next. */
static pthread_mutex_t notice_mutex = PTHREAD_MUTEX_INITIALIZER;
static int notice_running, notice_overlaps, notice_count, notice_overrun_sum, notice_mode;
static pthread_t notice_thread;
static int notice_cancel_ready;
static void ordered_notice(union sigval value) {
    (void)value;
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    if (notice_running) notice_overlaps++;
    notice_running = 1;
    notice_count++;
    notice_thread = pthread_self();
    int mode = notice_mode;
    /* With the count, in one section: a notice of the timer before, still
     * running, is counted and offers itself, or neither. */
    if (mode == 2) notice_cancel_ready = 1;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
    if (mode == 1) {
        CHECK(pthread_mutex_lock(&notice_mutex) == 0);
        notice_running = 0;
        CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
        pthread_exit(NULL);
    } else {
        sleep_ms(1000);
    }
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    notice_running = 0;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
}
static timer_t notice_timer;
/* The sum of notices and overruns at one notice counts the expiries up to the
 * moment the timer's helper took its count. That moment is before the notice
 * began, and after the second notice before it ended: the helper reads the
 * clock in a pass later than the one that made the notice between them, which
 * found the second one ended. The row keeps one such reading: the last whose two
 * bounds are within 50 ms, or else the narrowest. */
static long long notice_ends[2], notice_floor, notice_ceiling, notice_begin;
static int notice_sum, notice_disarmed;
static void overrun_notice(union sigval value) {
    (void)value;
    long long begun = now_ns();
    int over = timer_getoverrun(notice_timer);
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    if (notice_running) notice_overlaps++;
    notice_running = 1;
    notice_count++;
    notice_overrun_sum += over;
    long long floor = notice_ends[0], width = begun - floor;
    int narrow = width <= 50000000;
    int narrower = notice_ceiling - notice_floor > 50000000 && width < notice_ceiling - notice_floor;
    if (notice_count >= 15 && (narrow || notice_sum == 0 || narrower)) {
        notice_sum = notice_count + notice_overrun_sum;
        notice_floor = floor;
        notice_ceiling = begun;
    }
    int stop = notice_count >= 15 && begun - notice_begin >= 400000000;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
    sleep_ms(10);
    if (stop) {
        /* No other notice is alive: every one that was given has read its
         * overrun. */
        struct itimerspec off;
        memset(&off, 0, sizeof off);
        CHECK(timer_settime(notice_timer, 0, &off, NULL) == 0);
    }
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    notice_disarmed |= stop;
    notice_ends[0] = notice_ends[1];
    notice_ends[1] = now_ns();
    notice_running = 0;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
}
/* A notice whose thread is refused leaves its expiries to the next one. The
 * timer fires every 5 ms and the start of the first notice's thread is
 * refused: the next expiry, 5 ms later, takes the refused one along as
 * overrun. */
static volatile int after_refusal = -1;
static timer_t refused_timer;
static void after_refusal_notice(union sigval value) {
    (void)value;
    if (after_refusal < 0) after_refusal = timer_getoverrun(refused_timer);
}
static void refused_notice_is_counted(void) {
    struct sigevent event;
    struct itimerspec every = {{0, 5000000}, {0, 5000000}};
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = after_refusal_notice;
    /* No thread of an earlier step is still being started: it would take the
     * refusal. */
    settled_places();
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &refused_timer) == 0);
    /* The timer's own thread exists by now: the next start is the notice's. */
    relibc_threads_fail_next_start();
    CHECK(timer_settime(refused_timer, 0, &every, NULL) == 0);
    for (int i = 0; i < 1000 && after_refusal < 0; i++) sleep_ms(10);
    CHECK(timer_delete(refused_timer) == 0);
    if (after_refusal < 1)
        FAIL("the notice after a refused one counts %d overruns: the refused expiry is lost", after_refusal);
    printf("relibc-threads: the expiry of a refused notice thread is counted by the next notice ok\n");
}

static timer_t rearm_timer;
static volatile int rearm_calls;

static void rearm_notice(union sigval value) {
    (void)value;
    struct itimerspec once = {{0, 0}, {0, 1000000}};
    if (++rearm_calls < 10) CHECK(timer_settime(rearm_timer, 0, &once, NULL) == 0);
    /* The new expiry comes while this notice is alive. */
    sleep_ms(10);
}

/* A one-shot timer whose function arms it again: the expiry that comes while
 * the notice is alive gets its own notice after it. */
static void a_one_shot_armed_from_its_notice_fires(void) {
    struct sigevent event;
    struct itimerspec once = {{0, 0}, {0, 1000000}};
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = rearm_notice;
    rearm_calls = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &rearm_timer) == 0);
    CHECK(timer_settime(rearm_timer, 0, &once, NULL) == 0);
    for (int i = 0; i < 6000 && rearm_calls < 10; i++) {
        stage_round++;
        sleep_ms(10);
    }
    if (rearm_calls != 10) FAIL("a one-shot timer armed from its notice called it %d times of 10", rearm_calls);
    CHECK(timer_delete(rearm_timer) == 0);
    sleep_ms(30);
    printf("relibc-threads: a one-shot timer armed from its notice fires each time ok\n");
}

/* The thread of a one-shot timer's only notice is refused: the timer asks
 * again and the function is called. */
static volatile int single_calls;
static long long single_called;
static void single_notice(union sigval value) {
    (void)value;
    single_called = now_ns();
    single_calls++;
}
static void a_refused_one_shot_notice_is_given_later(void) {
    struct sigevent event;
    struct itimerspec once = {{0, 0}, {0, 20000000}};
    timer_t timer;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = single_notice;
    single_calls = 0;
    settled_places();
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    /* The timer's own thread exists by now: the next start is the notice's. */
    relibc_threads_fail_next_start();
    long long begin = now_ns();
    CHECK(timer_settime(timer, 0, &once, NULL) == 0);
    for (int i = 0; i < 6000 && single_calls < 1; i++) {
        stage_round++;
        sleep_ms(10);
    }
    sleep_ms(50);
    if (single_calls != 1) FAIL("a one-shot timer whose notice thread was refused called it %d times of 1", single_calls);
    /* Refused at 20 ms or later and asked again 10 ms after that. */
    if (single_called - begin < 30000000)
        FAIL("a refused notice was asked for again after %lld us", (single_called - begin) / 1000 - 20000);
    CHECK(timer_delete(timer) == 0);
    sleep_ms(30);
    printf("relibc-threads: a refused one-shot notice is given later ok\n");
}

/* Expiries that wait for the running notice end with the disarming. */
static timer_t disarmed_timer;
static volatile int disarmed_calls, disarmed_done;
static void disarming_notice(union sigval value) {
    (void)value;
    struct itimerspec off;
    memset(&off, 0, sizeof off);
    if (++disarmed_calls > 1) return;
    /* Expiries come and wait meanwhile. */
    sleep_ms(30);
    CHECK(timer_settime(disarmed_timer, 0, &off, NULL) == 0);
    disarmed_done = 1;
}
static void a_disarmed_timer_gives_no_waiting_notice(void) {
    struct sigevent event;
    struct itimerspec every = {{0, 1000000}, {0, 1000000}};
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = disarming_notice;
    disarmed_calls = disarmed_done = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &disarmed_timer) == 0);
    CHECK(timer_settime(disarmed_timer, 0, &every, NULL) == 0);
    for (int i = 0; i < 6000 && !disarmed_done; i++) {
        stage_round++;
        sleep_ms(10);
    }
    CHECK(disarmed_done);
    sleep_ms(200);
    if (disarmed_calls != 1) FAIL("a timer disarmed by its notice called it %d times of 1", disarmed_calls);
    CHECK(timer_delete(disarmed_timer) == 0);
    sleep_ms(30);
    printf("relibc-threads: a disarmed timer gives no waiting notice ok\n");
}

/* A periodic timer whose notice thread is refused asks again soon: it does
 * not wait for its next expiry, here an hour later. */
static timer_t hourly_timer;
static volatile int hourly_calls, hourly_overrun;
static long long hourly_called;
static void hourly_notice(union sigval value) {
    (void)value;
    hourly_called = now_ns();
    hourly_overrun = timer_getoverrun(hourly_timer);
    hourly_calls++;
}
static void a_refused_hourly_notice_is_given_soon(void) {
    struct sigevent event;
    struct itimerspec hourly = {{3600, 0}, {0, 20000000}};
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = hourly_notice;
    hourly_calls = 0;
    settled_places();
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &hourly_timer) == 0);
    /* The timer's own thread exists by now: the next start is the notice's. */
    relibc_threads_fail_next_start();
    long long begin = now_ns();
    CHECK(timer_settime(hourly_timer, 0, &hourly, NULL) == 0);
    for (int i = 0; i < 6000 && hourly_calls < 1; i++) {
        stage_round++;
        sleep_ms(10);
    }
    sleep_ms(50);
    if (hourly_calls != 1) FAIL("a periodic timer whose notice thread was refused called it %d times of 1", hourly_calls);
    CHECK(hourly_overrun == 0);
    /* Refused at 20 ms or later and asked again 10 ms after that. */
    CHECK(hourly_called - begin >= 30000000);
    CHECK(timer_delete(hourly_timer) == 0);
    sleep_ms(30);
    printf("relibc-threads: a refused periodic notice is given soon ok\n");
}

/* relibc's variant for the probes. stafeto_probe_timer_locked runs `run` while
 * the calling thread holds the lock of the thread timers, and
 * stafeto_probe_timer_hold has the next timer_settime or timer_gettime on one
 * run `run` with that lock free: timer_settime between reading its clock and
 * its hold, timer_gettime between its hold and reading the clock. */
void stafeto_probe_timer_locked(void (*run)(void));
void stafeto_probe_timer_hold(void (*run)(void));

/* A handler that calls a timer function while its thread is inside one: the
 * signal is delivered when the thread lets go of the timers' lock. */
static timer_t locked_timer;
static volatile int locked_handled, locked_early, locked_get, locked_set, locked_done;
static void locked_handler(int signal) {
    (void)signal;
    struct itimerspec at, off;
    memset(&off, 0, sizeof off);
    locked_get = timer_gettime(locked_timer, &at);
    locked_set = timer_settime(locked_timer, 0, &off, NULL);
    locked_handled++;
}
static void raise_under_lock(void) {
    CHECK(raise(SIGUSR2) == 0);
    locked_early = locked_handled;
}
static void *signals_under_lock(void *arg) {
    stafeto_probe_timer_locked(raise_under_lock);
    locked_done = 1;
    return arg;
}
static void a_handler_under_the_timer_lock_returns(void) {
    struct sigevent event;
    struct sigaction action, old;
    pthread_t caller;
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = single_notice;
    memset(&action, 0, sizeof action);
    action.sa_handler = locked_handler;
    CHECK(sigaction(SIGUSR2, &action, &old) == 0);
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &locked_timer) == 0);
    CHECK(pthread_create(&caller, &small, signals_under_lock, NULL) == 0);
    for (int i = 0; i < 6000 && !locked_done; i++) {
        stage_round++;
        sleep_ms(10);
    }
    if (!locked_done) FAIL("a handler that calls a timer function while its thread holds the timers' lock did not return");
    CHECK(pthread_join(caller, NULL) == 0);
    if (locked_early) FAIL("a signal was delivered inside the timers' lock");
    CHECK(locked_handled == 1 && locked_get == 0 && locked_set == 0);
    CHECK(timer_delete(locked_timer) == 0);
    CHECK(sigaction(SIGUSR2, &old, NULL) == 0);
    sleep_ms(30);
    printf("relibc-threads: a handler calls timer functions while its thread is in one ok\n");
}

static void held_caller_notice(union sigval value) { (void)value; }
static void hold_for_intervals(void) { sleep_ms(250); }

/* A caller held inside a call for longer than the interval of its timer still
 * reads at most one interval, as the time left and as the old value. */
static void a_held_caller_reads_at_most_an_interval(void) {
    struct sigevent event;
    struct itimerspec every = {{0, 100000000}, {0, 100000000}}, off, at;
    timer_t timer;
    memset(&event, 0, sizeof event);
    memset(&off, 0, sizeof off);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = held_caller_notice;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    CHECK(timer_settime(timer, 0, &every, NULL) == 0);
    stafeto_probe_timer_hold(hold_for_intervals);
    CHECK(timer_gettime(timer, &at) == 0);
    long long left = at.it_value.tv_sec * 1000000000LL + at.it_value.tv_nsec;
    if (left <= 0 || left > 100000000LL)
        FAIL("a held timer_gettime read %lld ns of an interval of 100 ms", left);
    stafeto_probe_timer_hold(hold_for_intervals);
    CHECK(timer_settime(timer, 0, &off, &at) == 0);
    left = at.it_value.tv_sec * 1000000000LL + at.it_value.tv_nsec;
    if (left <= 0 || left > 100000000LL)
        FAIL("a held timer_settime gave back %lld ns of an interval of 100 ms", left);
    CHECK(timer_gettime(timer, &at) == 0);
    if (at.it_value.tv_sec || at.it_value.tv_nsec || at.it_interval.tv_sec || at.it_interval.tv_nsec)
        FAIL("a timer taken off still shows a setting: interval %lld ns", at.it_interval.tv_sec * 1000000000LL + at.it_interval.tv_nsec);
    CHECK(timer_delete(timer) == 0);
    sleep_ms(30);
    printf("relibc-threads: a held caller reads at most one interval ok\n");
}

static sem_t timer_inside, timer_go;
static timer_t held_timer;
static volatile int held_result, held_errno;
static void hold_timer_call(void) {
    CHECK(sem_post(&timer_inside) == 0);
    while (sem_wait(&timer_go) != 0) CHECK(errno == EINTR);
}
static void *calls_settime(void *arg) {
    struct itimerspec off;
    memset(&off, 0, sizeof off);
    held_result = timer_settime(held_timer, 0, &off, NULL);
    held_errno = errno;
    return arg;
}

/* A timer deleted while another thread is in a call on it: the call, and every
 * call after it, answers EINVAL. */
static void a_timer_deleted_under_a_call_is_refused(void) {
    struct sigevent event;
    struct itimerspec at, off;
    pthread_t caller;
    memset(&event, 0, sizeof event);
    memset(&off, 0, sizeof off);
    event.sigev_notify = SIGEV_THREAD;
    event.sigev_notify_function = single_notice;
    CHECK(sem_init(&timer_inside, 0, 0) == 0);
    CHECK(sem_init(&timer_go, 0, 0) == 0);
    /* A timer on processor time: its timer_settime holds the lock twice. */
    CHECK(timer_create(CLOCK_PROCESS_CPUTIME_ID, &event, &held_timer) == 0);
    stafeto_probe_timer_hold(hold_timer_call);
    CHECK(pthread_create(&caller, &small, calls_settime, NULL) == 0);
    while (sem_wait(&timer_inside) != 0) CHECK(errno == EINTR);
    CHECK(timer_delete(held_timer) == 0);
    /* The timer's own thread frees the timer meanwhile. */
    sleep_ms(50);
    CHECK(sem_post(&timer_go) == 0);
    CHECK(pthread_join(caller, NULL) == 0);
    if (held_result != -1 || held_errno != EINVAL)
        FAIL("a call on a timer deleted under it returned %d (error %d)", held_result, held_errno);
    CHECK(timer_delete(held_timer) == -1 && errno == EINVAL);
    CHECK(timer_gettime(held_timer, &at) == -1 && errno == EINVAL);
    CHECK(timer_settime(held_timer, 0, &off, NULL) == -1 && errno == EINVAL);
    CHECK(timer_getoverrun(held_timer) == -1 && errno == EINVAL);
    CHECK(sem_destroy(&timer_inside) == 0);
    CHECK(sem_destroy(&timer_go) == 0);
    printf("relibc-threads: a call on a timer deleted under it is refused ok\n");
}

/* The helper of a one-shot timer on processor time stands 200 ms between the
 * disarm and the signal (stafeto_probe_timer_gap). A read and a disarming setting made there
 * show the expiry once the signal exists, and the signal comes once. */
void stafeto_probe_timer_gap(void (*run)(void));
static volatile int gap_entered, gap_signals, gap_handler_saw;
static timer_t gap_timer;
static void stands_in_gap(void) {
    gap_entered = 1;
    sleep_ms(200);
}
static void gap_handler(int signal) {
    (void)signal;
    struct itimerspec at;
    if (timer_gettime(gap_timer, &at) != 0 || at.it_value.tv_sec || at.it_value.tv_nsec)
        gap_handler_saw = 1;
    gap_signals++;
}
/* The timer counts the processor time of the process: the waits below spin
 * while it must run. */
static void arm_into_the_gap(void) {
    struct itimerspec once = {{0, 0}, {0, 10000000}};
    gap_entered = gap_signals = 0;
    stafeto_probe_timer_gap(stands_in_gap);
    CHECK(timer_settime(gap_timer, 0, &once, NULL) == 0);
    for (long long until = now_ns() + 6000000000LL; !gap_entered && now_ns() < until;) {
    }
    CHECK(gap_entered);
}
static void a_one_shot_reads_as_expired_once_its_signal_exists(void) {
    struct sigevent event;
    struct sigaction action, old_action;
    struct itimerspec at, off;
    memset(&event, 0, sizeof event);
    memset(&off, 0, sizeof off);
    memset(&action, 0, sizeof action);
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGUSR2;
    action.sa_handler = gap_handler;
    CHECK(sigaction(SIGUSR2, &action, &old_action) == 0);
    CHECK(timer_create(CLOCK_PROCESS_CPUTIME_ID, &event, &gap_timer) == 0);
    arm_into_the_gap();
    for (;;) {
        CHECK(timer_gettime(gap_timer, &at) == 0);
        if (!at.it_value.tv_sec && !at.it_value.tv_nsec) break;
        sleep_ms(1);
    }
    for (int i = 0; i < 50 && !gap_signals; i++) sleep_ms(1);
    if (!gap_signals) FAIL("a one-shot timer read as expired with no signal");
    sleep_ms(250);
    CHECK(gap_signals == 1 && !gap_handler_saw);
    arm_into_the_gap();
    CHECK(timer_settime(gap_timer, 0, &off, &at) == 0);
    CHECK(!at.it_value.tv_sec && !at.it_value.tv_nsec);
    for (int i = 0; i < 500 && !gap_signals; i++) sleep_ms(1);
    if (!gap_signals) FAIL("the signal of an expiry read as past was lost at a disarming");
    sleep_ms(250);
    CHECK(gap_signals == 1 && !gap_handler_saw);
    CHECK(timer_delete(gap_timer) == 0);
    CHECK(sigaction(SIGUSR2, &old_action, NULL) == 0);
    printf("relibc-threads: a one-shot timer reads as expired once its signal exists ok\n");
}

static void one_notice_at_a_time(void) {
    struct sigevent event;
    struct itimerspec every = {{0, 1000000}, {0, 1000000}};
    memset(&event, 0, sizeof event);
    event.sigev_notify = SIGEV_THREAD;
    /* A function that sleeps 10 ms under a period of 1 ms. */
    event.sigev_notify_function = overrun_notice;
    notice_running = notice_overlaps = notice_count = notice_overrun_sum = 0;
    notice_ends[0] = notice_ends[1] = notice_floor = notice_ceiling = 0;
    notice_sum = notice_disarmed = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &notice_timer) == 0);
    /* The timer is armed at some time between the two readings. */
    long long begin = now_ns();
    notice_begin = begin;
    CHECK(timer_settime(notice_timer, 0, &every, NULL) == 0);
    long long armed = now_ns();
    /* The notice that is the 15th or later, 400 ms or more after the arming,
     * disarms the timer: the count is reached on every sound system, and the
     * sum below holds for any length. */
    for (int i = 0; i < 6000; i++) {
        CHECK(pthread_mutex_lock(&notice_mutex) == 0);
        int done = notice_disarmed;
        CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
        if (done) break;
        stage_round++;
        sleep_ms(10);
    }
    CHECK(notice_disarmed);
    CHECK(timer_delete(notice_timer) == 0);
    sleep_ms(30);
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    int count = notice_count, over = notice_overrun_sum, overlaps = notice_overlaps;
    int total = notice_sum;
    long long most_ms = (notice_ceiling - begin) / 1000000;
    long long least_ms = (notice_floor - armed) / 1000000;
    long long arming_ms = (armed - begin) / 1000000;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
    printf("relibc-threads: a timer of 1 ms with a function of 10 ms: %d notices, %d overruns, %d overlaps; a sum of %d for %lld to %lld ms (armed within %lld ms)\n", count, over, overlaps, total, least_ms, most_ms, arming_ms);
    if (overlaps) FAIL("the function of a timer ran beside itself %d times", overlaps);
    if (count < 15) FAIL("only %d notices", count);
    if (total > most_ms + 2 || total < least_ms - 2)
        FAIL("a sum of %d notices and overruns for %lld to %lld expiries", total, least_ms, most_ms);
    /* A notice that ends with pthread_exit, many times the limit of one. */
    event.sigev_notify_function = ordered_notice;
    notice_mode = 1;
    notice_running = notice_count = 0;
    timer_t exiting;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &exiting) == 0);
    CHECK(timer_settime(exiting, 0, &every, NULL) == 0);
    for (int i = 0; i < 400 && notice_count < 12; i++) sleep_ms(5);
    int exits = notice_count;
    CHECK(timer_delete(exiting) == 0);
    if (exits < 12) FAIL("a timer whose function ends with pthread_exit gave %d notices", exits);
    /* A notice that is cancelled while it sleeps. */
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    notice_mode = 2;
    notice_count = notice_cancel_ready = 0;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &exiting) == 0);
    CHECK(timer_settime(exiting, 0, &every, NULL) == 0);
    for (int round = 0; round < 6; round++) {
        for (int i = 0; i < 600; i++) {
            CHECK(pthread_mutex_lock(&notice_mutex) == 0);
            int ready = notice_cancel_ready;
            pthread_t victim = notice_thread;
            if (ready) notice_cancel_ready = 0;
            CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
            if (ready) {
                CHECK(pthread_cancel(victim) == 0);
                break;
            }
            sleep_ms(5);
        }
    }
    CHECK(timer_delete(exiting) == 0);
    CHECK(pthread_mutex_lock(&notice_mutex) == 0);
    int cancelled = notice_count;
    CHECK(pthread_mutex_unlock(&notice_mutex) == 0);
    if (cancelled < 6) FAIL("a timer whose notices are cancelled gave %d notices", cancelled);
    printf("relibc-threads: the notices of a timer run in order and one at a time, overruns add up, and a notice that exits or is cancelled leaves the timer firing (%d exits, %d cancels) ok\n", exits, cancelled);
}

static void creation_has_no_inversion(void) {
    long long took = create_below();
    printf("relibc-threads: pthread_create returned after %lld us with a thread at level 20 spinning and the new thread at level 10 (bound %lld us)\n", took / 1000, BEHIND_SPINNER_NS / 1000);
    if (took > BEHIND_SPINNER_NS)
        FAIL("pthread_create of a thread below a spinner returned only after %lld us (bound %lld us)", took / 1000, BEHIND_SPINNER_NS / 1000);
    printf("relibc-threads: pthread_create does not wait for a thread below a spinner ok\n");
    took = first_line_above();
    printf("relibc-threads: a thread at level 30 made by a thread at level 10 ran its first line after %lld us with a thread at level 20 spinning (bound %lld us)\n", took / 1000, BEHIND_SPINNER_NS / 1000);
    if (took > BEHIND_SPINNER_NS)
        FAIL("a new thread above its creator ran its first line only after %lld us (bound %lld us)", took / 1000, BEHIND_SPINNER_NS / 1000);
    printf("relibc-threads: a thread above its creator does not wait for the creator ok\n");
    refused_start();
    many_threads_and_timers();
    one_notice_at_a_time();
    refused_notice_is_counted();
    a_one_shot_armed_from_its_notice_fires();
    a_refused_one_shot_notice_is_given_later();
    a_disarmed_timer_gives_no_waiting_notice();
    a_refused_hourly_notice_is_given_soon();
    a_handler_under_the_timer_lock_returns();
    a_held_caller_reads_at_most_an_interval();
    a_timer_deleted_under_a_call_is_refused();
    a_one_shot_reads_as_expired_once_its_signal_exists();
}


/* The stacks of threads are lazy objects (kernel decision lazy, stafeto#1083, #1084): the pages take
 * their frames when a thread touches them, but for the top 64 KiB, and all at once for a thread of
 * real time. */
#define LAZY_MAX 64
static sem_t lazy_ready, lazy_go;
static void *lazy_addr[LAZY_MAX];
static void *lazy_park(void *arg) {
    long i = (long)arg;
    int local = 0;
    lazy_addr[i] = (void *)&local;
    CHECK(sem_post(&lazy_ready) == 0);
    while (sem_wait(&lazy_go) != 0 && errno == EINTR) {}
    return NULL;
}

/* The pages, and those with frames, of the lazy stack that holds `address`; 0 when none does. */
static unsigned long lazy_touches;
static unsigned long lazy_stack(void *address, unsigned long *pages, unsigned long *base) {
    unsigned long quads[4 * 96];
    int n = relibc_threads_lazy(quads, 96);
    for (int i = 0; i < n; i++) {
        unsigned long at = quads[4 * i], count = quads[4 * i + 1];
        if ((unsigned long)address >= at && (unsigned long)address < at + count * 4096) {
            *pages = count;
            *base = at;
            lazy_touches = quads[4 * i + 3];
            return quads[4 * i + 2] + 1;
        }
    }
    return 0;
}
#define PRESENT(address, pages, base) (lazy_stack(address, &pages, &base) - 1)

static void *lazy_inherit(void *arg) {
    /* A thread made with the default attributes by a thread of real time takes its policy. */
    pthread_t child;
    CHECK(pthread_create(&child, NULL, lazy_park, (void *)((long)arg + 10)) == 0);
    while (sem_wait(&lazy_go) != 0 && errno == EINTR) {}
    CHECK(pthread_join(child, NULL) == 0);
    return NULL;
}

/* The touches that enter the kernel when every page of the stack that holds `address` is written;
 * the pages go one byte each, at the low end of each, far from the frames of the parked thread. */
static unsigned long touch_all(void *address) {
    unsigned long pages, base;
    PRESENT(address, pages, base);
    unsigned long before = lazy_touches;
    for (unsigned long p = 0; p + 4 < pages; p++) *(volatile char *)(base + p * 4096 + 1) = 1;
    PRESENT(address, pages, base);
    return lazy_touches - before;
}

static pthread_t lazy_thread_with(long i, size_t size, int policy, void *(*body)(void *)) {
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setstacksize(&attr, size) == 0);
    if (policy != SCHED_OTHER) {
        struct sched_param param = {.sched_priority = 3};
        CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
        CHECK(pthread_attr_setschedpolicy(&attr, policy) == 0);
        CHECK(pthread_attr_setschedparam(&attr, &param) == 0);
    }
    pthread_t thread;
    int made = pthread_create(&thread, &attr, body, (void *)i);
    if (made != 0) FAIL("pthread_create of a stack of %zu bytes with policy %d gave %d", size, policy, made);
    CHECK(pthread_attr_destroy(&attr) == 0);
    while (sem_wait(&lazy_ready) != 0 && errno == EINTR) {}
    return thread;
}

static pthread_t lazy_thread(long i, size_t size, int policy) {
    return lazy_thread_with(i, size, policy, lazy_park);
}

static void lazy_release(pthread_t *threads, int n) {
    for (int i = 0; i < n; i++) CHECK(sem_post(&lazy_go) == 0);
    for (int i = 0; i < n; i++) CHECK(pthread_join(threads[i], NULL) == 0);
}

static sigjmp_buf bus_back;
static volatile int bus_code, bus_signal;
static void bus_handler(int signal, siginfo_t *info, void *context) {
    (void)context;
    bus_signal = signal;
    bus_code = info->si_code;
    siglongjmp(bus_back, 1);
}

static void lazy_stacks(void) {
    CHECK(sem_init(&lazy_ready, 0, 0) == 0);
    CHECK(sem_init(&lazy_go, 0, 0) == 0);
    unsigned long pages, base, present;
    pthread_t threads[24];
    /* Four threads of 8 MiB and sixteen of 2 MiB, which take their stacks as the pool of libuv and
     * the threads of Rust do: 64 MiB of address space, and the frames of what the threads touch. */
    long total = 0;
    for (int i = 0; i < 4; i++) threads[i] = lazy_thread(i, 8u << 20, SCHED_OTHER);
    for (int i = 4; i < 20; i++) threads[i] = lazy_thread(i, 2u << 20, SCHED_OTHER);
    for (int i = 0; i < 20; i++) {
        present = PRESENT(lazy_addr[i], pages, base);
        CHECK(pages == (i < 4 ? 2048u : 512u));
        CHECK(present >= 16 && present <= 20);
        total += present;
    }
    printf("relibc-threads: 4 stacks of 8 MiB and 16 of 2 MiB hold %ld pages with frames of %d ok\n", total, 4 * 2048 + 16 * 512);
    CHECK(total < 20 * 20);
    /* A touch takes one page's frame, a second touch of it none. */
    present = PRESENT(lazy_addr[5], pages, base);
    *(volatile char *)(base + 100 * 4096) = 1;
    CHECK(PRESENT(lazy_addr[5], pages, base) == present + 1);
    *(volatile char *)(base + 100 * 4096 + 17) = 2;
    CHECK(PRESENT(lazy_addr[5], pages, base) == present + 1);
    CHECK(*(volatile char *)(base + 200 * 4096) == 0);
    CHECK(PRESENT(lazy_addr[5], pages, base) == present + 2);
    /* The guard below the stack is no lazy page: it stays SEGV. */
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = bus_handler;
    action.sa_flags = SA_SIGINFO;
    CHECK(sigaction(SIGSEGV, &action, NULL) == 0 && sigaction(SIGBUS, &action, NULL) == 0);
    bus_signal = 0;
    if (sigsetjmp(bus_back, 1) == 0) {
        *(volatile char *)(base - 8) = 1;
        FAIL("a write into the guard did not fault");
    }
    CHECK(bus_signal == SIGSEGV);
    printf("relibc-threads: a touch takes the frame of its page alone, and the guard below the stack faults with SIGSEGV ok\n");
    /* A touch the quota cannot pay for is a SIGBUS with BUS_ADRERR; after the quota is back it works. */
    enum { CHUNKS = 4096 };
    static void *chunks[CHUNKS];
    static size_t sizes[CHUNKS];
    int held = 0;
    for (size_t size = 1u << 20; size >= 8192 && held < CHUNKS; size /= 2) {
        void *p;
        while (held < CHUNKS && (p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) != MAP_FAILED) {
            sizes[held] = size;
            chunks[held++] = p;
        }
    }
    /* What the heap cannot take is left in pieces of a page: touching the pages of a stack, one
     * after the other, finds the end of the quota. */
    volatile char *probe = (volatile char *)(base + 300 * 4096);
    int touched = 0;
    bus_signal = 0;
    bus_code = 0;
    if (sigsetjmp(bus_back, 1) == 0) {
        for (; touched < 200; touched++) probe[(long)touched * 4096] = 1;
        for (int i = 0; i < held; i++) munmap(chunks[i], sizes[i]);
        FAIL("a touch with the quota spent did not fault (%d chunks held)", held);
    }
    for (int i = 0; i < held; i++) munmap(chunks[i], sizes[i]);
    CHECK(bus_signal == SIGBUS && bus_code == BUS_ADRERR);
    probe[(long)touched * 4096] = 1;
    printf("relibc-threads: a touch the quota cannot pay for is SIGBUS with BUS_ADRERR (%d chunks held, %d pages touched first), and works again once memory is back ok\n", held, touched);
    lazy_release(threads, 20);
    /* mlockall(MCL_CURRENT) gives every stack all its frames. */
    for (int i = 0; i < 2; i++) threads[i] = lazy_thread(i, 1u << 20, SCHED_OTHER);
    CHECK(PRESENT(lazy_addr[0], pages, base) < pages);
    if (mlockall(MCL_CURRENT) != 0) FAIL("mlockall(MCL_CURRENT) gave errno %d", errno);
    CHECK(PRESENT(lazy_addr[0], pages, base) == pages && PRESENT(lazy_addr[1], pages, base) == pages);
    CHECK(touch_all(lazy_addr[0]) == 0 && touch_all(lazy_addr[1]) == 0);
    CHECK(munlockall() == 0);
    printf("relibc-threads: mlockall(MCL_CURRENT) gives the stacks of the threads all their frames ok\n");
    /* MCL_FUTURE: a thread made after it has its whole stack at once; one made after munlockall has not. */
    CHECK(mlockall(MCL_FUTURE) == 0);
    threads[2] = lazy_thread(2, 1u << 20, SCHED_OTHER);
    CHECK(PRESENT(lazy_addr[2], pages, base) == pages);
    CHECK(touch_all(lazy_addr[2]) == 0);
    CHECK(munlockall() == 0);
    threads[3] = lazy_thread(3, 1u << 20, SCHED_OTHER);
    CHECK(PRESENT(lazy_addr[3], pages, base) < pages);
    printf("relibc-threads: under mlockall(MCL_FUTURE) a stack has all its frames from the start ok\n");
    lazy_release(threads, 4);
    /* An explicit real-time policy in the attributes: the whole stack, before the thread's first line. */
    threads[0] = lazy_thread(0, 1u << 20, SCHED_FIFO);
    CHECK(PRESENT(lazy_addr[0], pages, base) == pages);
    /* No touch of any page enters the kernel: the pages have descriptors as well as frames. */
    CHECK(touch_all(lazy_addr[0]) == 0);
    threads[1] = lazy_thread(1, 1u << 20, SCHED_RR);
    CHECK(PRESENT(lazy_addr[1], pages, base) == pages);
    /* A thread that goes to real time later takes the rest of its stack then. */
    threads[2] = lazy_thread(2, 1u << 20, SCHED_OTHER);
    CHECK(PRESENT(lazy_addr[2], pages, base) < pages);
    struct sched_param param = {.sched_priority = 3};
    CHECK(pthread_setschedparam(threads[2], SCHED_FIFO, &param) == 0);
    CHECK(PRESENT(lazy_addr[2], pages, base) == pages);
    CHECK(touch_all(lazy_addr[2]) == 0);
    /* A thread that inherits the policy of its creator has the whole of its stack as well. */
    threads[3] = lazy_thread_with(3, 1u << 20, SCHED_FIFO, lazy_inherit);
    CHECK(PRESENT(lazy_addr[13], pages, base) == pages && pages == 32);
    CHECK(touch_all(lazy_addr[13]) == 0);
    printf("relibc-threads: a stack has all its frames and no touch enters the kernel with an explicit SCHED_FIFO or SCHED_RR, once its thread goes to one, and when it inherits one ok\n");
    /* Five threads wait: the three, the thread of real time that made another, and that one. */
    for (int i = 0; i < 5; i++) CHECK(sem_post(&lazy_go) == 0);
    for (int i = 0; i < 4; i++) CHECK(pthread_join(threads[i], NULL) == 0);
}

/* RLIMIT_DATA counts the stacks of threads by their pages that have frames, and mlockall(MCL_CURRENT)
 * checks RLIMIT_MEMLOCK against what the process holds once the frames of the stacks are taken
 * (stafeto#1097). The limits are found by bisection, since the memory the program holds is not known. */
static struct rlimit old_data, old_lock;

static int map_fits(rlim_t limit) {
    struct rlimit r = old_data;
    r.rlim_cur = limit;
    CHECK(setrlimit(RLIMIT_DATA, &r) == 0);
    void *p = mmap(NULL, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        CHECK(errno == ENOMEM);
        return 0;
    }
    CHECK(munmap(p, 64 * 4096) == 0);
    return 1;
}

static int lock_fits(rlim_t limit) {
    struct rlimit r = old_lock;
    r.rlim_cur = limit;
    CHECK(setrlimit(RLIMIT_MEMLOCK, &r) == 0);
    int made = mlockall(MCL_CURRENT);
    if (made != 0) {
        if (errno != ENOMEM && errno != EPERM) FAIL("mlockall under a limit of %lu bytes gave errno %d", (unsigned long)limit, errno);
        return 0;
    }
    CHECK(munlockall() == 0);
    return 1;
}

static rlim_t smallest(int (*fits)(rlim_t), rlim_t high) {
    rlim_t low = 0;
    CHECK(fits(high));
    while (high - low > 4096) {
        rlim_t middle = (low + high) / 2 / 4096 * 4096;
        if (fits(middle)) high = middle; else low = middle;
    }
    return high;
}

static void lazy_accounting(void) {
    unsigned long pages, base;
    pthread_t threads[5];
    CHECK(getrlimit(RLIMIT_DATA, &old_data) == 0 && getrlimit(RLIMIT_MEMLOCK, &old_lock) == 0);
    /* The limit of locked memory, for a program that is not the superuser's: the frames the stacks
     * are to take count before they are taken. */
    CHECK(setuid(1000) == 0);
    rlim_t held = smallest(lock_fits, old_lock.rlim_max < (rlim_t)1 << 28 ? old_lock.rlim_max : (rlim_t)1 << 28);
    for (int i = 0; i < 4; i++) threads[i] = lazy_thread(i, 2u << 20, SCHED_OTHER);
    unsigned long before[4];
    for (int i = 0; i < 4; i++) {
        before[i] = PRESENT(lazy_addr[i], pages, base);
        CHECK(before[i] < pages);
    }
    CHECK(!lock_fits(held + (1u << 20)));
    CHECK(errno == ENOMEM);
    for (int i = 0; i < 4; i++) CHECK(PRESENT(lazy_addr[i], pages, base) == before[i]);
    CHECK(msync((void *)base, 4096, MS_SYNC | MS_INVALIDATE) == 0);
    CHECK(lock_fits(held + (16u << 20)));
    CHECK(mlockall(MCL_CURRENT) == 0);
    for (int i = 0; i < 4; i++) CHECK(PRESENT(lazy_addr[i], pages, base) == pages);
    CHECK(munlockall() == 0);
    lazy_release(threads, 4);
    CHECK(setrlimit(RLIMIT_MEMLOCK, &old_lock) == 0);
    printf("relibc-threads: mlockall(MCL_CURRENT) checks RLIMIT_MEMLOCK against the frames the stacks take, and takes none past it ok\n");
    /* RLIMIT_DATA: the least limit that lets a mapping of 64 pages through grows by the pages with
     * frames of a stack of 8 MiB (the 16 of the top, a few more of the thread's own work), and
     * by no part of its 2048. */
    for (int i = 0; i < 4; i++) threads[i] = lazy_thread(i, 8u << 20, SCHED_OTHER);
    for (int i = 0; i < 4; i++) CHECK(PRESENT(lazy_addr[i], pages, base) < 64 && pages == 2048);
    rlim_t four = smallest(map_fits, old_data.rlim_max < (rlim_t)1 << 28 ? old_data.rlim_max : (rlim_t)1 << 28);
    CHECK(four < (rlim_t)2 << 20);
    threads[4] = lazy_thread(4, 8u << 20, SCHED_OTHER);
    rlim_t five = smallest(map_fits, old_data.rlim_max < (rlim_t)1 << 28 ? old_data.rlim_max : (rlim_t)1 << 28);
    CHECK(five >= four && five - four < 32 * 4096);
    unsigned long quads[4 * 96];
    int stacks = relibc_threads_lazy(quads, 96);
    CHECK(stacks >= 5);
    CHECK(map_fits(old_data.rlim_max));
    CHECK(map_fits(five));
    for (int i = 0; i < 5; i++) {
        unsigned long present = PRESENT(lazy_addr[i], pages, base);
        *(volatile char *)(base + 4096) = 1;
        CHECK(PRESENT(lazy_addr[i], pages, base) == present + 1);
        rlim_t exact = five + (i + 1) * 4096;
        CHECK(!map_fits(exact - 1));
        CHECK(map_fits(exact));
    }
    CHECK(setrlimit(RLIMIT_DATA, &old_data) == 0);
    lazy_release(threads, 5);
    printf("relibc-threads: %d lazy mappings, DATA hard limit %lu, five touches added 20480 bytes\n",
           stacks, (unsigned long)old_data.rlim_max);
    printf("relibc-threads: RLIMIT_DATA counts five stacks of 8 MiB by their pages with frames (%lu KiB with four, %lu with five) ok\n", (unsigned long)four / 1024, (unsigned long)five / 1024);
}

/* A stream of signals that keeps itself going: the handler of SIGUSR1 sends SIGUSR1 to its own
 * thread, which is pending until the handler returns, until `stream_end` handlers ran. */
static volatile int stream_seen, stream_end, stream_moved;
static volatile unsigned long stream_steps, stream_steps_seen;
/* Not 0: the handler that brings it to 0 sends STREAM_LOWER to its own thread. */
static volatile int stream_sends_lower;
#define STREAM_LOWER (SIGRTMIN + 1)
#define STREAM_RAISED (SIGRTMIN + 2)
/* A stream that a test stops itself, long before this end. */
#define LONG_STREAM 40000
static void stream_next(int signal) {
    (void)signal;
    if (stream_steps != stream_steps_seen) {
        stream_steps_seen = stream_steps;
        stream_moved++;
    }
    if (stream_sends_lower && --stream_sends_lower == 0) pthread_kill(pthread_self(), STREAM_LOWER);
    if (++stream_seen < stream_end) pthread_kill(pthread_self(), SIGUSR1);
}
static void stream_next_info(int signal, siginfo_t *info, void *context) {
    (void)info;
    (void)context;
    stream_next(signal);
}
static volatile int raised_seen;
static void note_raised(int signal) {
    (void)signal;
    raised_seen++;
}
static void note_raised_info(int signal, siginfo_t *info, void *context) {
    (void)info;
    (void)context;
    note_raised(signal);
}
/* The queued signal of delivery_limits. Every thread of the program blocks it but the one that
 * takes it, so that a signal of the process has one target. */
#define QUEUED_SIGNAL (SIGRTMIN + 9)
static volatile int order_seen[4], order_count;
static void note_order(int signal) {
    if (order_count < 4) order_seen[order_count] = signal;
    order_count++;
}
static void note_order_info(int signal, siginfo_t *info, void *context) {
    (void)info;
    (void)context;
    note_order(signal);
}
static volatile int queued_seen, queued_wrong;
static void note_queued(int signal, siginfo_t *info, void *context) {
    (void)signal;
    (void)context;
    if (info->si_value.sival_int != queued_seen) queued_wrong++;
    queued_seen++;
}
static long long monotonic_ms(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
/* Starts a stream of `end` signals: the call that unblocks it takes its share and returns. */
static void stream_start(int end) {
    sigset_t one;
    CHECK(sigemptyset(&one) == 0 && sigaddset(&one, SIGUSR1) == 0);
    stream_seen = 0;
    stream_end = end;
    CHECK(pthread_sigmask(SIG_BLOCK, &one, NULL) == 0);
    CHECK(raise(SIGUSR1) == 0);
    CHECK(pthread_sigmask(SIG_UNBLOCK, &one, NULL) == 0);
}
/* Computes, with no call that would take a signal, until the stream ends or a time passes. */
static void stream_wait(long long ms) {
    long long begin = monotonic_ms();
    while (stream_seen < stream_end && monotonic_ms() - begin < ms) stream_steps++;
}
/* Twenty signals of different numbers, pending together in a delivery that an entry brought. */
static const int many[] = {SIGHUP,  SIGINT,  SIGQUIT, SIGILL,  SIGTRAP, SIGABRT, SIGBUS,
                           SIGFPE,  SIGSEGV, SIGUSR2, SIGPIPE, SIGALRM, SIGTERM, SIGCHLD,
                           SIGVTALRM, SIGPROF, SIGSYS, SIGURG,  SIGXCPU, SIGXFSZ};
enum { MANY = sizeof many / sizeof many[0] };
static volatile int many_runs[64], many_count, many_wrong, many_last, many_jump_at;
static sigjmp_buf many_back;
static void note_many(int signal) {
    if (signal < many_last) many_wrong++;
    many_last = signal;
    many_runs[signal]++;
    if (++many_count == many_jump_at) siglongjmp(many_back, 1);
}
/* Blocked while the handler of SIGUSR1 runs: its raises are pending together at its return. */
static void raise_many(int signal) {
    (void)signal;
    for (int i = 0; i < MANY; i++) raise(many[i]);
}
static void *sends_usr1(void *arg) {
    while (!sender_stored) sleep_ms(1);
    sleep_ms(2);
    CHECK(pthread_kill((pthread_t)arg, SIGUSR1) == 0);
    return NULL;
}
static void many_signals(int jump_at) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = note_many;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    for (int i = 0; i < MANY; i++) CHECK(sigaddset(&action.sa_mask, many[i]) == 0);
    for (int i = 0; i < MANY; i++) CHECK(sigaction(many[i], &action, NULL) == 0);
    action.sa_handler = raise_many;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    for (int again = 0; again < 20; again++) {
        memset((void *)many_runs, 0, sizeof many_runs);
        many_count = many_wrong = many_last = 0;
        many_jump_at = jump_at;
        static pthread_t sender;
        if (sigsetjmp(many_back, 1) == 0) {
            sender_stored = 0;
            CHECK(pthread_create(&sender, &small, sends_usr1, (void *)pthread_self()) == 0);
            sender_stored = 1;
        }
        /* No call of the program: what the entry leaves comes by itself. */
        long long begin = monotonic_ms();
        while (many_count < MANY && monotonic_ms() - begin < 2000) {}
        CHECK(many_count == MANY);
        for (int i = 0; i < MANY; i++) CHECK(many_runs[many[i]] == 1);
        /* The lowest number goes first, and a delivery that stops changes nothing of it. */
        if (!jump_at) CHECK(many_wrong == 0);
        CHECK(pthread_join(sender, NULL) == 0);
    }
    action.sa_handler = SIG_DFL;
    for (int i = 0; i < MANY; i++) CHECK(sigaction(many[i], &action, NULL) == 0);
}
static void suspends_in_a_stream(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaddset(&action.sa_mask, SIGHUP) == 0);
    action.sa_handler = stream_next;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(sigemptyset(&action.sa_mask) == 0);
    action.sa_handler = note_raised;
    CHECK(sigaction(SIGHUP, &action, NULL) == 0);
    sigset_t hup, open, now;
    CHECK(sigemptyset(&hup) == 0 && sigaddset(&hup, SIGHUP) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &hup, &open) == 0);
    CHECK(sigdelset(&open, SIGHUP) == 0);
    for (int i = 0; i < 100; i++) {
        stream_start(400);
        raised_seen = 0;
        CHECK(raise(SIGHUP) == 0 && raised_seen == 0);
        CHECK(sigsuspend(&open) == -1 && errno == EINTR);
        CHECK(raised_seen == 1);
        CHECK(pthread_sigmask(SIG_SETMASK, NULL, &now) == 0 && sigismember(&now, SIGHUP));
        stream_wait(2000);
        CHECK(stream_seen == 400);
    }
    CHECK(pthread_sigmask(SIG_UNBLOCK, &hup, NULL) == 0);
    action.sa_handler = SIG_DFL;
    CHECK(sigaction(SIGHUP, &action, NULL) == 0);
}
static void *computes_in_a_stream(void *arg) {
    CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
    stream_start(1 << 30);
    for (;;) stream_steps++;
    return arg;
}
static void cancels_in_a_stream(void) {
    for (int i = 0; i < 20; i++) {
        pthread_t thread;
        void *value;
        stream_seen = 0;
        CHECK(pthread_create(&thread, &small, computes_in_a_stream, NULL) == 0);
        while (stream_seen < 200) sleep_ms(1);
        CHECK(pthread_cancel(thread) == 0);
        CHECK(pthread_join(thread, &value) == 0 && value == PTHREAD_CANCELED);
    }
}

/* A delivery takes a bounded number of signals, and the code an entry interrupted runs before the
 * next one. Each part is a stage of the watchdog. */
static void delivery_limits(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = stream_next;
    /* The handler's own send delivers what it leaves open: SIGTERM waits for it to return. */
    CHECK(sigaddset(&action.sa_mask, SIGTERM) == 0);
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(sigemptyset(&action.sa_mask) == 0);
    action.sa_handler = note_raised;
    CHECK(sigaction(SIGTERM, &action, NULL) == 0);

    /* Under SCHED_FIFO no quantum brings the thread into the kernel. */
    int policy;
    struct sched_param old, fifo;
    CHECK(pthread_getschedparam(pthread_self(), &policy, &old) == 0);
    fifo = old;
    fifo.sched_priority = 10;
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &fifo) == 0);
    stream_start(400);
    /* Some forty entries: a few milliseconds on an idle machine, far more on a busy one. That
     * a deadline brings each one is judged under -icount by the test init (upcall window). */
    stream_wait(2000);
    CHECK(stream_seen == 400);
    printf("relibc-threads: a stream longer than a delivery takes ends with no further send ok\n");
    CHECK(pthread_setschedparam(pthread_self(), policy, &old) == 0);

    /* How much the interrupted code does between two entries is the machine's: the stream
     * is long enough for a slow one, and stops once the code has gone on. The length of the
     * code's time is bounded under -icount by the test init (upcall window). */
    stream_moved = 0;
    stream_start(LONG_STREAM);
    CHECK(stream_seen < LONG_STREAM);
    for (long long begin = monotonic_ms(); stream_moved == 0 && stream_seen < LONG_STREAM && monotonic_ms() - begin < 2000;)
        stream_steps++;
    stream_end = 0;
    CHECK(stream_moved > 0);
    printf("relibc-threads: the code a stream of signals interrupts goes on between the entries ok\n");

    stream_start(2000);
    CHECK(raise(SIGTERM) == 0);
    CHECK(raised_seen == 1);
    stream_wait(2000);
    CHECK(stream_seen == 2000);
    stage = 17;
    /* With SA_SIGINFO the call hands its delivery to the thread's own entry. Repeated, so that
     * the code runs warm. */
    enum { AGAIN = 100 };
    CHECK(sigaddset(&action.sa_mask, SIGTERM) == 0);
    action.sa_flags = SA_SIGINFO;
    action.sa_sigaction = stream_next_info;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(sigemptyset(&action.sa_mask) == 0);
    action.sa_sigaction = note_raised_info;
    CHECK(sigaction(SIGTERM, &action, NULL) == 0);
    for (int i = 0; i < AGAIN; i++) {
        stage_round = i;
        stream_start(400);
        raised_seen = 0;
        CHECK(raise(SIGTERM) == 0);
        CHECK(raised_seen == 1);
        stream_wait(2000);
        CHECK(stream_seen == 400);
    }
    action.sa_flags = 0;
    stage = 18;
    /* SA_SIGINFO on the raised signal alone: the call runs the stream itself and hands over at
     * the raised signal, past its limit. */
    CHECK(sigaddset(&action.sa_mask, SIGTERM) == 0);
    action.sa_handler = stream_next;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(sigemptyset(&action.sa_mask) == 0);
    for (int i = 0; i < AGAIN; i++) {
        stage_round = i;
        stream_start(400);
        raised_seen = 0;
        CHECK(raise(SIGTERM) == 0);
        CHECK(raised_seen == 1);
        stream_wait(2000);
        CHECK(stream_seen == 400);
    }
    stage = 19;
    /* A lower real-time number that comes while the call raises a higher one goes first. */
    for (int info = 0; info < 2; info++) {
        action.sa_flags = 0;
        action.sa_handler = stream_next;
        CHECK(sigaddset(&action.sa_mask, STREAM_LOWER) == 0);
        CHECK(sigaddset(&action.sa_mask, STREAM_RAISED) == 0);
        CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
        CHECK(sigemptyset(&action.sa_mask) == 0);
        if (info) {
            action.sa_flags = SA_SIGINFO;
            action.sa_sigaction = note_order_info;
        } else {
            action.sa_handler = note_order;
        }
        CHECK(sigaction(STREAM_LOWER, &action, NULL) == 0);
        CHECK(sigaction(STREAM_RAISED, &action, NULL) == 0);
        for (int i = 0; i < AGAIN; i++) {
            /* The stream still runs when raise is called, on a fast machine or a slow one. */
            stream_start(LONG_STREAM);
            order_count = 0;
            stream_sends_lower = 10;
            CHECK(raise(STREAM_RAISED) == 0);
            stream_end = 0;
            if (order_count != 2)
                printf("relibc-threads: order_count %d, %d handlers of the stream, %d left until the lower signal\n", order_count, stream_seen, stream_sends_lower);
            CHECK(order_count == 2);
            CHECK(order_seen[0] == STREAM_LOWER && order_seen[1] == STREAM_RAISED);
        }
    }
    action.sa_flags = 0;
    printf("relibc-threads: raise returns after its handler while lower signals keep coming ok\n");

    stage = 20;
    many_signals(0);
    printf("relibc-threads: twenty signals pending in an entry are all handled, lowest first ok\n");
    /* The eighth handler of the delivery is the seventh of the twenty. */
    stage = 21;
    many_signals(7);
    printf("relibc-threads: after siglongjmp out of the eighth handler the rest come ok\n");
    stage = 22;
    suspends_in_a_stream();
    printf("relibc-threads: sigsuspend in a stream of signals handles its signal and returns ok\n");
    stage = 23;
    cancels_in_a_stream();
    printf("relibc-threads: asynchronous cancellation ends a thread in a stream of signals ok\n");

    stage = 24;
    enum { QUEUED = 32 };
    action.sa_sigaction = note_queued;
    action.sa_flags = SA_SIGINFO;
    CHECK(sigaction(QUEUED_SIGNAL, &action, NULL) == 0);
    sigset_t one;
    CHECK(sigemptyset(&one) == 0 && sigaddset(&one, QUEUED_SIGNAL) == 0);
    for (int again = 0; again < 100; again++) {
        queued_seen = 0;
        CHECK(pthread_sigmask(SIG_BLOCK, &one, NULL) == 0);
        for (int i = 0; i < QUEUED; i++) {
            union sigval value = {.sival_int = i};
            CHECK(sigqueue(getpid(), QUEUED_SIGNAL, value) == 0);
        }
        CHECK(pthread_sigmask(SIG_UNBLOCK, &one, NULL) == 0);
        CHECK(queued_seen == QUEUED && queued_wrong == 0);
    }
    printf("relibc-threads: 32 queued signals are handled before pthread_sigmask returns, in order ok\n");
}

static void *returns_at_once(void *arg) { return arg; }

/* The stack of a joined thread is mapped until a later thread ends or is made.
 * mlockall(MCL_CURRENT) takes no frames for it and waits for no thread: a stack of 16 MiB, the
 * whole quota, then the join of a thread below a SCHED_FIFO caller on the caller's one CPU, which
 * has run no further than the post that woke the join. Under mlockall(MCL_FUTURE) pthread_create
 * gives back the stack of a thread that ended before it takes the frames of the next. */
static pthread_t joined_after(pthread_attr_t *attr, size_t size, int policy, int priority) {
    pthread_t thread;
    struct sched_param param = { .sched_priority = priority };
    CHECK(pthread_attr_setstacksize(attr, size) == 0 && pthread_attr_setschedpolicy(attr, policy) == 0);
    CHECK(pthread_attr_setschedparam(attr, &param) == 0);
    int made = pthread_create(&thread, attr, returns_at_once, NULL);
    if (made != 0) FAIL("pthread_create of a stack of %zu bytes gave %d", size, made);
    CHECK(pthread_join(thread, NULL) == 0);
    return thread;
}

static void lock_after_join(void) {
    cpu_set_t one, old;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    CHECK(sched_getaffinity(0, sizeof old, &old) == 0 && sched_setaffinity(0, sizeof one, &one) == 0);
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    struct sched_param param = { .sched_priority = 10 };
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &param) == 0);
    joined_after(&attr, 16u << 20, SCHED_OTHER, 0);
    int locked = mlockall(MCL_CURRENT);
    if (locked != 0) printf("relibc-threads: mlockall right after a join gave errno %d\n", errno);
    CHECK(locked == 0);
    CHECK(munlockall() == 0);
    printf("relibc-threads: mlockall(MCL_CURRENT) takes no frames for the stack of a joined thread ok\n");
    joined_after(&attr, 8u << 20, SCHED_FIFO, 1);
    if (mlockall(MCL_CURRENT) != 0) FAIL("mlockall after the join of a thread below gave errno %d", errno);
    CHECK(munlockall() == 0);
    param.sched_priority = 0;
    CHECK(pthread_setschedparam(pthread_self(), SCHED_OTHER, &param) == 0);
    printf("relibc-threads: a SCHED_FIFO caller locks its memory right after it joins a thread below it ok\n");
    /* The thread below runs its last steps and gives its frames up to the next row. */
    struct timespec ms = { 0, 10000000 };
    CHECK(nanosleep(&ms, NULL) == 0);
    CHECK(mlockall(MCL_FUTURE) == 0);
    for (int i = 0; i < 2; i++) {
        joined_after(&attr, 8u << 20, SCHED_OTHER, 0);
        CHECK(nanosleep(&ms, NULL) == 0);
    }
    CHECK(munlockall() == 0 && sched_setaffinity(0, sizeof old, &old) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    printf("relibc-threads: under mlockall(MCL_FUTURE) pthread_create reclaims the stack of an ended thread ok\n");
}

static void *touches_its_stack(void *arg) {
    volatile char pages[3 << 20];
    for (size_t i = 0; i < sizeof pages; i += 4096) pages[i] = 1;
    return arg;
}

/* The anonymous mappings of 1 MiB that fit beside what the process holds; all are given back. */
static int mappings_that_fit(void) {
    void *made[64];
    int count = 0;
    while (count < 64) {
        errno = 0;
        void *one = mmap(NULL, 1u << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (one == MAP_FAILED) break;
        made[count++] = one;
    }
    CHECK(count < 64 && errno == ENOMEM);
    for (int i = 0; i < count; i++) CHECK(munmap(made[i], 1u << 20) == 0);
    return count;
}

/* The stacks of two joined threads hold 6 MiB until something collects them: a mapping that
 * finds no room does. */
static void mmap_after_join(void) {
    /* The last thread of the row before gives its stack back when another is made. */
    sleep_ms(100);
    pthread_t earlier;
    CHECK(pthread_create(&earlier, &small, returns_at_once, NULL) == 0 && pthread_join(earlier, NULL) == 0);
    sleep_ms(100);
    int before = mappings_that_fit();
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 4u << 20) == 0);
    pthread_t threads[2];
    for (int i = 0; i < 2; i++) CHECK(pthread_create(&threads[i], &attr, touches_its_stack, NULL) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    /* The threads run their last steps; nothing below makes or ends a thread. */
    sleep_ms(100);
    int after = mappings_that_fit();
    if (after + 1 < before) printf("relibc-threads: %d mappings of 1 MiB fit before two joined threads, %d after\n", before, after);
    CHECK(after + 1 >= before);
    printf("relibc-threads: mmap takes the frames of joined threads' stacks at the limit ok\n");
}

/* As `mappings_that_fit`, for allocations of 1 MiB. */
static int allocations_that_fit(void) {
    void *made[64];
    int count = 0;
    while (count < 64) {
        errno = 0;
        void *one = malloc(1u << 20);
        if (one == NULL) break;
        made[count++] = one;
    }
    CHECK(count < 64 && errno == ENOMEM);
    for (int i = 0; i < count; i++) free(made[i]);
    return count;
}

/* The same through malloc, which takes the memory of joined threads' stacks back once it left the
 * allocator's critical section (#1951). */
static void malloc_after_join(void) {
    sleep_ms(100);
    pthread_t earlier;
    CHECK(pthread_create(&earlier, &small, returns_at_once, NULL) == 0 && pthread_join(earlier, NULL) == 0);
    sleep_ms(100);
    int before = allocations_that_fit();
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0 && pthread_attr_setstacksize(&attr, 4u << 20) == 0);
    pthread_t threads[2];
    for (int i = 0; i < 2; i++) CHECK(pthread_create(&threads[i], &attr, touches_its_stack, NULL) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    sleep_ms(100);
    int after = allocations_that_fit();
    if (after + 1 < before) printf("relibc-threads: %d allocations of 1 MiB fit before two joined threads, %d after\n", before, after);
    CHECK(after + 1 >= before);
    printf("relibc-threads: malloc takes the frames of joined threads' stacks at the limit ok\n");
}

int main(void) {
    /* Before the first thread, which inherits the mask. */
    sigset_t queued;
    CHECK(sigemptyset(&queued) == 0 && sigaddset(&queued, QUEUED_SIGNAL) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &queued, NULL) == 0);
    main_thread_at_its_base();
    stack_address();
    CHECK(pthread_attr_init(&small) == 0);
    CHECK(pthread_attr_setstacksize(&small, 65536) == 0);
    sigset_t usr, before;
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    CHECK(pthread_sigmask(SIG_BLOCK, &usr, &before) == 0);
    CHECK(pthread_create(&dog, &small, watchdog, NULL) == 0);
    CHECK(pthread_sigmask(SIG_SETMASK, &before, NULL) == 0);
    stage = 1;
    table_rounds();
    stage = 2;
    exits_under_signals("the leaving thread");
    stage = 16;
    exits_under_a_tight_loop();
    stage = 17;
    open_watchdog();
    exits_under_signals("the watchdog");
    stage = 3;
    synchronization();
    stage = 4;
    wake_order();
    stage = 5;
    cancellation();
    stage = 6;
    long_jump();
    stage = 7;
    /* The sections up to delivery_limits() have threads that spin at priorities under the
     * top while main goes on: main, SCHED_OTHER below them all, takes the top. */
    struct sched_param top = {.sched_priority = 32};
    CHECK(sched_setscheduler(0, SCHED_RR, &top) == SCHED_OTHER);
    clock_page();
    lowered_thread();
    lowered_by_another_thread();
    timer_follows_the_level();
    handler_keeps_the_deadline();
    creation_has_no_inversion();
    stage = 16;
    delivery_limits();
    top.sched_priority = 0;
    CHECK(sched_setscheduler(0, SCHED_OTHER, &top) == SCHED_RR);
    stage = 14;
    lazy_stacks();
    lock_after_join();
    mmap_after_join();
    stage = 8;
    leave_sigwait();
    stage = 9;
    detach_after_end();
    stage = 10;
    flush_all_streams();
    stage = 11;
    priorities();
    stage = 12;
    robust_mutexes();
    cancel_when_enabled();
    cancel_points();
    stage = 13;
    timed_waits_across_a_second();
    stage = 15;
    lazy_accounting();
    /* The last one: the allocator keeps what it freed, and the rows above measure a small program. */
    malloc_after_join();
    printf("relibc-threads: ok\n");
    return 0;
}
