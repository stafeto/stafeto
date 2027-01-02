/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* Who gets a signal of the process among real-time threads (cargo xtask
 * sched-recipe signal). Each row runs in a program of its own, so a row that
 * fails leaves the others alone.
 *
 * queued:      two threads wait in sigwait for a real-time signal, two values
 *              are queued: each thread comes back with one.
 * two-signals: both wait for two signals, which come before the first thread
 *              runs: it takes one and the other thread takes the other.
 * longjmp:     a thread is woken for the signal and leaves its wait by
 *              siglongjmp from a handler of another one: the other waiter
 *              takes the signal.
 * worker-term, worker-chld: the main thread waits in sigwait and another
 *              thread lets the signal through, at its default action; another
 *              program sends it, and the main thread takes it.
 * cancel:      a thread is woken for the signal and an asynchronous
 *              cancellation ends it there; its cleanup handler joins the other
 *              waiter, which takes the signal.
 * polled:      a handler that runs inside a sigwait polls a signalfd of
 *              another set; the wait goes on for its own set.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sys/signalfd.h>
#include <poll.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define CHECK(cond) do { if (!(cond)) { printf("signal: check failed at line %d: %s\n", __LINE__, #cond); exit(2); } } while (0)

/* The levels of the rows: the sender stands above the threads that wait, so
 * both signals are sent before either of them runs. */
#define SENDER 20
#define WAITER 10

static void sleep_ms(int ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    CHECK(nanosleep(&t, NULL) == 0);
}

static void own_priority(int priority) {
    struct sched_param p = {.sched_priority = priority};
    CHECK(sched_setscheduler(0, SCHED_FIFO, &p) >= 0);
}

static pthread_t fifo_thread(void *(*body)(void *), void *arg, int priority) {
    pthread_attr_t attr;
    pthread_t thread;
    struct sched_param p = {.sched_priority = priority};
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_FIFO) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &p) == 0);
    CHECK(pthread_create(&thread, &attr, body, arg) == 0);
    CHECK(pthread_attr_destroy(&attr) == 0);
    return thread;
}

/* One thread in sigwait for `set`: the signal and value it came back with. */
struct waiter {
    sigset_t set;
    volatile int signal, value, back;
};

static void *wait_thread(void *arg) {
    struct waiter *w = arg;
    siginfo_t info;
    w->signal = sigwaitinfo(&w->set, &info);
    w->value = info.si_value.sival_int;
    w->back = 1;
    /* The thread lives on: its end would send a signal that waits on its way. */
    sleep_ms(2000);
    return NULL;
}

static void block_all(void) {
    sigset_t all;
    CHECK(sigfillset(&all) == 0);
    CHECK(pthread_sigmask(SIG_SETMASK, &all, NULL) == 0);
}

static void send_value(int signal, int value) {
    union sigval v = {.sival_int = value};
    CHECK(sigqueue(getpid(), signal, v) == 0);
}

/* Two waiters for `set`, then `first` and `second` with the values 1 and 2. */
static int two_waiters(const char *name, int count, int first, int second) {
    static struct waiter w[2];
    block_all();
    own_priority(SENDER);
    for (int i = 0; i < 2; i++) {
        CHECK(sigemptyset(&w[i].set) == 0);
        for (int s = 0; s < count; s++) CHECK(sigaddset(&w[i].set, SIGRTMIN + s) == 0);
        fifo_thread(wait_thread, &w[i], WAITER);
    }
    sleep_ms(50);
    send_value(first, 1);
    send_value(second, 2);
    sleep_ms(500);
    sigset_t pending;
    CHECK(sigpending(&pending) == 0);
    printf("signal: %s: %d of 2 threads came back, values %d and %d, pending %d %d\n", name,
           w[0].back + w[1].back, w[0].value, w[1].value, sigismember(&pending, first),
           sigismember(&pending, second));
    return !(w[0].back && w[1].back && w[0].value + w[1].value == 3 && w[0].value * w[1].value == 2);
}

static sigjmp_buf out;
static volatile int jumped, woken;

static void leave_the_wait(int signal) {
    (void)signal;
    siglongjmp(out, 1);
}

static void *jumping_thread(void *arg) {
    struct waiter *w = arg;
    sigset_t one;
    CHECK(sigemptyset(&one) == 0 && sigaddset(&one, SIGUSR1) == 0);
    /* The mask stays as the handler had it: setting one would send the signal on its way. */
    if (sigsetjmp(out, 0) == 0) {
        CHECK(pthread_sigmask(SIG_UNBLOCK, &one, NULL) == 0);
        siginfo_t info;
        w->signal = sigwaitinfo(&w->set, &info);
        woken = 1;
    } else {
        jumped = 1;
    }
    /* The thread lives on: its end would send the signal on its way too. */
    sleep_ms(2000);
    return NULL;
}

static int longjmp_row(void) {
    static struct waiter w[2];
    struct sigaction action = {.sa_handler = leave_the_wait};
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGUSR1, &action, NULL) == 0);
    block_all();
    own_priority(SENDER);
    for (int i = 0; i < 2; i++) CHECK(sigemptyset(&w[i].set) == 0 && sigaddset(&w[i].set, SIGRTMIN) == 0);
    pthread_t jumping = fifo_thread(jumping_thread, &w[0], WAITER);
    sleep_ms(20);
    fifo_thread(wait_thread, &w[1], WAITER);
    sleep_ms(50);
    send_value(SIGRTMIN, 1);
    CHECK(pthread_kill(jumping, SIGUSR1) == 0);
    sleep_ms(500);
    printf("signal: longjmp: jumped %d, first thread took it %d, second thread came back %d with %d\n",
           jumped, woken, w[1].back, w[1].value);
    return !(jumped && !woken && w[1].back && w[1].value == 1);
}

static pthread_t second;
static volatile int joined;

static void *second_thread(void *arg) {
    struct waiter *w = arg;
    siginfo_t info;
    w->signal = sigwaitinfo(&w->set, &info);
    w->value = info.si_value.sival_int;
    w->back = 1;
    return NULL;
}

static void join_second(void *arg) {
    (void)arg;
    joined = pthread_join(second, NULL) == 0;
}

static void *cancelled_thread(void *arg) {
    struct waiter *w = arg;
    CHECK(pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) == 0);
    pthread_cleanup_push(join_second, NULL);
    siginfo_t info;
    w->signal = sigwaitinfo(&w->set, &info);
    woken = 1;
    sleep_ms(2000);
    pthread_cleanup_pop(0);
    return NULL;
}

static int cancel_row(void) {
    static struct waiter w[2];
    block_all();
    own_priority(SENDER);
    for (int i = 0; i < 2; i++) CHECK(sigemptyset(&w[i].set) == 0 && sigaddset(&w[i].set, SIGRTMIN) == 0);
    pthread_t cancelled = fifo_thread(cancelled_thread, &w[0], WAITER);
    sleep_ms(20);
    second = fifo_thread(second_thread, &w[1], WAITER);
    sleep_ms(50);
    send_value(SIGRTMIN, 1);
    CHECK(pthread_cancel(cancelled) == 0);
    sleep_ms(500);
    printf("signal: cancel: first thread took it %d, second thread came back %d with %d, joined %d\n", woken,
           w[1].back, w[1].value, joined);
    return !(!woken && w[1].back && w[1].value == 1 && joined);
}

static int polled_fd;

static void poll_other_set(int signal) {
    (void)signal;
    struct pollfd p = {.fd = polled_fd, .events = POLLIN};
    CHECK(poll(&p, 1, 1) == 0);
    woken = 1;
}

static void *polled_thread(void *arg) {
    sigset_t one;
    CHECK(sigemptyset(&one) == 0 && sigaddset(&one, SIGUSR1) == 0);
    CHECK(pthread_sigmask(SIG_UNBLOCK, &one, NULL) == 0);
    return second_thread(arg);
}

static int polled_row(void) {
    static struct waiter w;
    struct sigaction action = {.sa_handler = poll_other_set};
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGUSR1, &action, NULL) == 0);
    block_all();
    own_priority(SENDER);
    sigset_t other;
    CHECK(sigemptyset(&other) == 0 && sigaddset(&other, SIGUSR2) == 0);
    polled_fd = signalfd(-1, &other, 0);
    CHECK(polled_fd >= 0);
    CHECK(sigemptyset(&w.set) == 0 && sigaddset(&w.set, SIGRTMIN) == 0);
    pthread_t thread = fifo_thread(polled_thread, &w, WAITER);
    sleep_ms(20);
    CHECK(pthread_kill(thread, SIGUSR1) == 0);
    sleep_ms(100);
    send_value(SIGRTMIN, 1);
    sleep_ms(500);
    printf("signal: polled: handler ran %d, thread came back %d with %d\n", woken, w.back, w.value);
    return !(woken && w.back && w.value == 1);
}

static void *open_to(void *arg) {
    sigset_t set;
    CHECK(sigemptyset(&set) == 0 && sigaddset(&set, (int)(long)arg) == 0);
    CHECK(pthread_sigmask(SIG_UNBLOCK, &set, NULL) == 0);
    for (;;) sleep_ms(1000);
    return NULL;
}

/* The program that sends `signal` to `pid` after 100 ms, and stays a while:
 * its end would send SIGCHLD too. */
static int send_later(pid_t pid, int signal) {
    sleep_ms(100);
    CHECK(kill(pid, signal) == 0);
    sleep_ms(1000);
    return 0;
}

static int worker_row(int signal) {
    sigset_t set;
    CHECK(sigemptyset(&set) == 0 && sigaddset(&set, signal) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &set, NULL) == 0);
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, open_to, (void *)(long)signal) == 0);
    sleep_ms(20);
    char to[16], number[16];
    snprintf(to, sizeof to, "%d", getpid());
    snprintf(number, sizeof number, "%d", signal);
    char *argv[] = {"procs-child", "send", to, number, NULL};
    pid_t pid;
    CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, NULL, argv, environ) == 0);
    struct timespec limit = {0, 600000000};
    siginfo_t info;
    int got = sigtimedwait(&set, &info, &limit);
    printf("signal: worker: the main thread's wait for %d gave %d\n", signal, got);
    return got != signal;
}

extern void recipe_note_handlers(void);
extern _Bool recipe_in_handler(void);

static sigjmp_buf out_of_handler;
static volatile int stayed;

__attribute__((noinline)) static void jump_to(sigjmp_buf *here) { siglongjmp(*here, 1); }

/* A jump that stays inside the handler, then one that leaves it. */
static void jumping_handler(int signal) {
    sigjmp_buf inside;
    (void)signal;
    if (sigsetjmp(inside, 0) == 0) jump_to(&inside);
    stayed = recipe_in_handler();
    jump_to(&out_of_handler);
}

static void jumping_siginfo(int signal, siginfo_t *info, void *context) {
    (void)info;
    (void)context;
    jumping_handler(signal);
}

/* The layer's note of a handler (handlers::active) stays through a siglongjmp inside the handler
 * and goes with the one that leaves it, for both shapes of handler. */
static int handler_jump_row(void) {
    recipe_note_handlers();
    for (int with_info = 0; with_info < 2; with_info++) {
        struct sigaction action = {0};
        if (with_info) {
            action.sa_sigaction = jumping_siginfo;
            action.sa_flags = SA_SIGINFO;
        } else {
            action.sa_handler = jumping_handler;
        }
        CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
        stayed = -1;
        CHECK(!recipe_in_handler());
        if (sigsetjmp(out_of_handler, 1) == 0) {
            raise(SIGUSR1);
            printf("signal: handler-jump: the handler returned\n");
            return 1;
        }
        if (stayed != 1 || recipe_in_handler()) {
            printf("signal: handler-jump: noted %d after the jump inside, %d after the one out\n",
                   stayed, recipe_in_handler());
            return 1;
        }
    }
    return 0;
}

static int run(const char *row) {
    if (strcmp(row, "queued") == 0) return two_waiters(row, 1, SIGRTMIN, SIGRTMIN);
    if (strcmp(row, "two-signals") == 0) return two_waiters(row, 2, SIGRTMIN, SIGRTMIN + 1);
    if (strcmp(row, "longjmp") == 0) return longjmp_row();
    if (strcmp(row, "cancel") == 0) return cancel_row();
    if (strcmp(row, "polled") == 0) return polled_row();
    if (strcmp(row, "handler-jump") == 0) return handler_jump_row();
    if (strcmp(row, "worker-term") == 0) return worker_row(SIGTERM);
    if (strcmp(row, "worker-chld") == 0) return worker_row(SIGCHLD);
    CHECK(0);
    return 2;
}

int signal_rows(int argc, char **argv) {
    static char *const rows[] = {"queued", "two-signals", "longjmp", "worker-term", "worker-chld",
                                 "cancel", "polled", "handler-jump"};
    if (argc > 3 && strcmp(argv[1], "send") == 0) return send_later(atoi(argv[2]), atoi(argv[3]));
    if (argc > 2 && strcmp(argv[1], "row") == 0) return run(argv[2]);
    int failed = 0;
    for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
        char *child[] = {"procs-child", "row", rows[i], NULL};
        pid_t pid;
        int status = 0;
        CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, NULL, child, environ) == 0);
        CHECK(waitpid(pid, &status, 0) == pid);
        int ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("signal: row %s: %s\n", rows[i], ok ? "ok" : "FAILED");
        failed += !ok;
    }
    if (!failed) printf("signal: ok\n");
    return failed != 0;
}
