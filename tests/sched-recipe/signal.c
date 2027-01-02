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
 *
 * A real-time thread gets a signal of the process while a busy thread below it
 * holds the main thread (stafeto#1845). The six ways a signal goes through the
 * process service, each with a period of 10 ms beside 750 ms of a busy thread
 * on CPU 0, and two controls that go past it: timer-sigwait, timer-handler,
 * timer-signalfd, itimer, kill, sigqueue, then pthread-kill and nanosleep.
 * raise-self and raise-other: the thread takes its real-time policy after its
 * start. fork, main-end, stop: the signals go on in a child of fork, after
 * the main thread and another one ended, and across SIGSTOP. exec and abort
 * end such a process as any other. term and tstp: the default actions with
 * the main thread held, and SIGCONT after. rt-main: a real-time main thread
 * in sigwait takes its timer beside a lower thread that lets the signal
 * through. highest: of two waiters the one of the highest priority. eintr:
 * threads asleep are not interrupted by the signals of others. ends: threads
 * raised and lowered while they end. full: a process with no thread to spare,
 * before and after the library's thread is made.
 * past-*: a thread of pthread_create ends by the call of rt, without pthread_exit: detached,
 * joinable, as the last thread, the only thread of a child of fork, beside the routing thread, as
 * the router of the signals, in a handler that interrupts its pthread_exit or its exit hook, and in
 * a handler that interrupts its open of a FIFO. past-atexit-*: the handlers of exit(0) that the
 * end of the last thread runs open and remove a file.
 *
 * On two CPUs: the six ways with the receiver on each CPU; high-router (the
 * receiver on a free CPU, a higher thread on a busy one, made first);
 * lowered (a program whose ceiling is low, beside a program that spins on the
 * other CPU); open (a higher thread lets the signal through on a busy CPU, a
 * lower one waits for it in sigwait); toggle (a thread changes the action of
 * SIGTSTP between the default and a handler while another program sends it:
 * each signal stops the process or runs the handler on a thread of the
 * program).
 */
#define _GNU_SOURCE
/* setitimer is one of the six ways a signal takes. */
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <semaphore.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <stdint.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/time.h>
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

#define MS 1000000LL
#define PERIOD_MS 10
/* The bound of a row whose times are virtual (one CPU), and the coarse one of
 * the rows on two CPUs, where the host's load stretches the times. */
#define ONE_CPU_LIMIT (2 * MS)
#define TWO_CPU_LIMIT (100 * MS)
#define DEFAULT_LIMIT (20 * MS)
/* A run of a path: the signals it must take in its window. */
#define WINDOW (800 * MS)
#define LEAST_TAKEN 50

static long long now(void) {
    struct timespec t;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t) == 0);
    return (long long)t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void sleep_until(long long when) {
    struct timespec t = {when / 1000000000LL, when % 1000000000LL};
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == EINTR) {
    }
}

static int cpus(void) { return (int)sysconf(_SC_NPROCESSORS_ONLN); }

static void use_cpus(int first, int last) {
    cpu_set_t set;
    CPU_ZERO(&set);
    for (int c = first; c <= last; c++) CPU_SET(c, &set);
    CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
}

/* A thread at SCHED_FIFO `priority` that starts on `cpu`. */
static pthread_t thread_on(void *(*body)(void *), void *arg, int priority, int cpu) {
    use_cpus(cpu, cpu);
    pthread_t thread = fifo_thread(body, arg, priority);
    use_cpus(0, cpus() - 1);
    return thread;
}

static sigset_t set_of(int signal) {
    sigset_t set;
    CHECK(sigemptyset(&set) == 0 && sigaddset(&set, signal) == 0);
    return set;
}

static void mask(int how, int signal) {
    sigset_t set = set_of(signal);
    CHECK(pthread_sigmask(how, &set, NULL) == 0);
}

enum path { TIMER_SIGWAIT, TIMER_HANDLER, TIMER_SIGNALFD, ITIMER, KILL, SIGQUEUE, PTHREAD_KILL, NANOSLEEP };
static const char *const path_names[] = {"timer-sigwait", "timer-handler", "timer-signalfd", "itimer",
                                         "kill", "sigqueue", "pthread-kill", "nanosleep"};

static volatile long long path_end, path_worst, path_next;
static volatile int path_taken, path_ready, path_go, path_mode;
static pthread_t path_receiver;

static void path_take(void) {
    long long t = now(), late = t - path_next;
    if (late > path_worst) path_worst = late;
    path_taken++;
    while (path_next <= t) path_next += PERIOD_MS * MS;
}

static void path_handler(int signal) {
    (void)signal;
    path_take();
}

static int path_signal(void) { return path_mode == ITIMER ? SIGALRM : SIGUSR1; }

/* The receiver: arms what sends the signal and takes it until the window ends. */
static void *receive_signals(void *arg) {
    int mode = path_mode, signal = path_signal(), fd = -1;
    sigset_t set = set_of(signal);
    timer_t timer;
    while (!path_go) sleep_until(now() + MS);
    if (mode == TIMER_HANDLER) {
        struct sigaction action = {.sa_handler = path_handler};
        CHECK(sigaction(signal, &action, NULL) == 0);
        mask(SIG_UNBLOCK, signal);
    }
    if (mode == TIMER_SIGNALFD) CHECK((fd = signalfd(-1, &set, 0)) >= 0);
    path_next = now() + (mode == KILL || mode == SIGQUEUE ? 150 : PERIOD_MS) * MS;
    if (mode <= TIMER_SIGNALFD) {
        struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = signal};
        struct itimerspec spec = {{0, PERIOD_MS * MS}, {path_next / 1000000000LL, path_next % 1000000000LL}};
        CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
        CHECK(timer_settime(timer, TIMER_ABSTIME, &spec, NULL) == 0);
    }
    if (mode == ITIMER) {
        struct itimerval spec = {{0, PERIOD_MS * 1000}, {0, PERIOD_MS * 1000}};
        CHECK(setitimer(ITIMER_REAL, &spec, NULL) == 0);
    }
    path_ready = 1;
    while (now() < path_end) {
        int got;
        if (mode == TIMER_HANDLER) {
            struct timespec t = {1, 0};
            nanosleep(&t, NULL);
            continue;
        }
        if (mode == TIMER_SIGNALFD) {
            struct signalfd_siginfo info;
            struct pollfd p = {fd, POLLIN, 0};
            CHECK(poll(&p, 1, -1) == 1);
            CHECK(read(fd, &info, sizeof info) == sizeof info);
        } else if (mode == NANOSLEEP) {
            sleep_until(path_next);
        } else {
            CHECK(sigwait(&set, &got) == 0);
        }
        path_take();
    }
    if (mode <= TIMER_SIGNALFD) CHECK(timer_delete(timer) == 0);
    if (mode == ITIMER) {
        struct itimerval off = {{0, 0}, {0, 0}};
        CHECK(setitimer(ITIMER_REAL, &off, NULL) == 0);
    }
    return arg;
}

static void *busy_until_end(void *arg) {
    while (!path_ready) sleep_until(now() + MS);
    while (now() < path_end - 50 * MS) {
    }
    return arg;
}

static void *send_by_pthread_kill(void *arg) {
    while (!path_ready) sleep_until(now() + MS / 10);
    while (now() < path_end + 20 * MS) {
        sleep_until(path_next);
        pthread_kill(path_receiver, SIGUSR1);
        sleep_until(now() + MS);
    }
    return arg;
}

/* The program that sends: a signal every period from `first` to `end`. */
static int sender_program(pid_t pid, long long first, long long end, int queued) {
    union sigval value = {0};
    for (long long next = first; next < end; next += PERIOD_MS * MS) {
        sleep_until(next);
        if ((queued ? sigqueue(pid, SIGUSR1, value) : kill(pid, SIGUSR1)) != 0 && errno == ESRCH) break;
    }
    return 0;
}

static pid_t spawn_row(char *const argv[], int priority) {
    posix_spawnattr_t attr;
    struct sched_param p = {.sched_priority = priority};
    pid_t pid;
    CHECK(posix_spawnattr_init(&attr) == 0);
    if (priority > 0) {
        CHECK(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSCHEDULER) == 0);
        CHECK(posix_spawnattr_setschedpolicy(&attr, SCHED_FIFO) == 0);
        CHECK(posix_spawnattr_setschedparam(&attr, &p) == 0);
    }
    CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, &attr, argv, environ) == 0);
    CHECK(posix_spawnattr_destroy(&attr) == 0);
    return pid;
}

static int passed(pid_t pid) {
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void *turn_real_time(void *arg) {
    struct sched_param p = {.sched_priority = 32};
    CHECK(pthread_setschedparam(pthread_self(), SCHED_FIFO, &p) == 0);
    return receive_signals(arg);
}

/* How the receiver gets its policy. */
enum raised { AT_START, BY_ITSELF, BY_MAIN };

/* One way of a signal to the receiver on `cpu`, the main thread on CPU 0 held
 * by a busy thread at SCHED_FIFO 10 there. */
static int path_row(const char *name, enum path mode, int cpu, int priority, long long limit, enum raised how) {
    pthread_t busy, sender = 0, receiver;
    pid_t pid = -1;
    path_mode = mode;
    path_taken = path_ready = path_go = 0;
    path_worst = 0;
    mask(SIG_BLOCK, path_signal());
    path_end = now() + WINDOW;
    if (how == AT_START) {
        path_go = 1;
        receiver = thread_on(receive_signals, NULL, priority, cpu);
    } else {
        use_cpus(cpu, cpu);
        CHECK(pthread_create(&receiver, NULL, how == BY_ITSELF ? turn_real_time : receive_signals, NULL) == 0);
        use_cpus(0, cpus() - 1);
        if (how == BY_MAIN) {
            struct sched_param p = {.sched_priority = priority};
            CHECK(pthread_setschedparam(receiver, SCHED_FIFO, &p) == 0);
        }
        path_go = 1;
    }
    path_receiver = receiver;
    if (mode == PTHREAD_KILL) sender = thread_on(send_by_pthread_kill, NULL, priority - 1, cpu);
    while (!path_ready) sleep_until(now() + MS);
    if (mode == KILL || mode == SIGQUEUE) {
        char to[24], first[24], end[24];
        snprintf(to, sizeof to, "%d", getpid());
        snprintf(first, sizeof first, "%lld", path_next);
        snprintf(end, sizeof end, "%lld", path_end + 30 * MS);
        char *argv[] = {"procs-child", "sender", to, first, end, mode == SIGQUEUE ? "q" : "k", NULL};
        use_cpus(cpus() - 1, cpus() - 1);
        pid = spawn_row(argv, 31);
        use_cpus(0, cpus() - 1);
    }
    busy = thread_on(busy_until_end, NULL, 10, 0);
    CHECK(pthread_join(receiver, NULL) == 0);
    CHECK(pthread_join(busy, NULL) == 0);
    if (sender) CHECK(pthread_join(sender, NULL) == 0);
    if (pid > 0) CHECK(passed(pid));
    printf("signal: %s: thread on cpu %d: %d taken, worst %lld us\n", name, cpu, path_taken, path_worst / 1000);
    return !(path_taken >= LEAST_TAKEN && path_worst <= limit);
}

/* A thread that waits for ever for the signals it was made with. */
static void *pause_thread(void *arg) {
    for (;;) sleep_ms(1000);
    return arg;
}

static void *spin_for(void *arg) {
    long long end = now() + (long long)(intptr_t)arg * MS;
    while (now() < end) {
    }
    return NULL;
}

static void *idle_for(void *arg) {
    sleep_ms((int)(intptr_t)arg);
    return NULL;
}

/* A program whose main thread is held by a thread of its own, with the signals
 * at their defaults: it waits to be killed or stopped. */
static void *spin_blocked(void *arg) {
    mask(SIG_BLOCK, SIGTERM);
    mask(SIG_BLOCK, SIGTSTP);
    return spin_for(arg);
}

static void held_program(void) {
    struct sched_param other = {0};
    CHECK(setpgid(0, 0) == 0);
    CHECK(pthread_setschedparam(pthread_self(), SCHED_OTHER, &other) == 0);
    thread_on(spin_blocked, (void *)(intptr_t)850, 10, 0);
    for (;;) sleep_ms(1000);
}

static int default_row(int signal) {
    own_priority(32);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) held_program();
    sleep_ms(200);
    int status = 0;
    long long at = now();
    CHECK(kill(child, signal) == 0);
    CHECK(waitpid(child, &status, WUNTRACED) == child);
    long long took = now() - at, went = 0;
    if (signal == SIGTSTP) {
        CHECK(WIFSTOPPED(status));
        at = now();
        CHECK(kill(child, SIGCONT) == 0);
        CHECK(waitpid(child, &status, WCONTINUED) == child && WIFCONTINUED(status));
        went = now() - at;
        CHECK(kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);
    } else {
        CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    }
    printf("signal: %s: acted after %lld us, went on after %lld us\n", signal == SIGTERM ? "term" : "tstp",
           took / 1000, went / 1000);
    return !(took <= DEFAULT_LIMIT && went <= DEFAULT_LIMIT);
}

static volatile int handled;

static void count_signal(int signal) {
    (void)signal;
    handled++;
}

static void *open_thread(void *arg) {
    mask(SIG_UNBLOCK, SIGUSR1);
    while (now() < path_end + 100 * MS) sleep_ms(20);
    return arg;
}

static int rt_main_row(void) {
    struct sigaction action = {.sa_handler = count_signal};
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    mask(SIG_BLOCK, SIGUSR1);
    own_priority(SENDER);
    path_end = now() + 300 * MS;
    pthread_t low;
    pthread_attr_t attr;
    struct sched_param other = {0};
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_OTHER) == 0);
    CHECK(pthread_attr_setschedparam(&attr, &other) == 0);
    CHECK(pthread_create(&low, &attr, open_thread, NULL) == 0);
    timer_t timer;
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    struct itimerspec spec = {{0, PERIOD_MS * MS}, {0, PERIOD_MS * MS}};
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0 && timer_settime(timer, 0, &spec, NULL) == 0);
    sigset_t set = set_of(SIGUSR1);
    int taken = 0, got;
    for (; taken + handled < 30; taken++) CHECK(sigwait(&set, &got) == 0);
    CHECK(timer_delete(timer) == 0);
    CHECK(pthread_join(low, NULL) == 0);
    printf("signal: rt-main: sigwait of the main thread took %d, the handler in the lower thread %d\n", taken, handled);
    return !(taken == 30 && handled == 0);
}

static int highest_row(void) {
    static struct waiter w[2];
    block_all();
    own_priority(SENDER);
    for (int i = 0; i < 2; i++) {
        CHECK(sigemptyset(&w[i].set) == 0 && sigaddset(&w[i].set, SIGUSR1) == 0);
        fifo_thread(wait_thread, &w[i], i == 0 ? 5 : WAITER);
    }
    sleep_ms(50);
    CHECK(kill(getpid(), SIGUSR1) == 0);
    sleep_ms(100);
    printf("signal: highest: the lower waiter came back %d, the higher one %d\n", w[0].back, w[1].back);
    return !(w[1].back && !w[0].back);
}

/* fork: a child of a process with a real-time thread gets the same bound. */
static int fork_row(void) {
    thread_on(pause_thread, NULL, WAITER, 0);
    sleep_ms(20);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(path_row("fork", TIMER_SIGWAIT, 0, 32, ONE_CPU_LIMIT, AT_START));
    return !passed(child);
}

static int end_row(int abort_it) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        thread_on(pause_thread, NULL, WAITER, 0);
        sleep_ms(20);
        if (abort_it) abort();
        char *argv[] = {"procs-child", "quit", NULL};
        execv("/bin/procs-child", argv);
        _exit(9);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    printf("signal: %s: status %#x\n", abort_it ? "abort" : "exec", status);
    return !(abort_it ? WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT
                      : WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void *receive_to_the_end(void *arg) {
    receive_signals(arg);
    printf("signal: main-end: %d taken over the ends of two threads, worst %lld us\n", path_taken, path_worst / 1000);
    exit(!(path_taken >= 30 && path_worst <= ONE_CPU_LIMIT));
}

static void *raise_to_wait(void *arg) { return idle_for(arg); }

static int main_end_row(void) {
    path_mode = TIMER_SIGWAIT;
    path_go = 1;
    mask(SIG_BLOCK, SIGUSR1);
    path_end = now() + 400 * MS;
    thread_on(raise_to_wait, (void *)(intptr_t)150, 32, 0);
    thread_on(receive_to_the_end, NULL, 31, 0);
    sleep_ms(50);
    pthread_exit(NULL);
}

/* One thread changes the action of SIGTSTP between the default and a handler while another
 * program sends it: each signal runs the handler on a thread of the program or stops the
 * process. */
#define TOGGLE_SIGNALS 1500

static int toggle_pipe[2];
static pthread_t toggle_main, toggle_changer;

static void toggle_handler(int signal) {
    (void)signal;
    pthread_t self = pthread_self();
    char where = pthread_equal(self, toggle_main) || pthread_equal(self, toggle_changer) ? 'p' : 'f';
    (void)!write(toggle_pipe[1], &where, 1);
}

static void *toggle_actions(void *arg) {
    struct sigaction handled_by = {.sa_handler = toggle_handler, .sa_flags = SA_RESTART};
    struct sigaction by_default = {.sa_handler = SIG_DFL};
    for (unsigned round = 0;; round++) {
        CHECK(sigaction(SIGTSTP, round % 2 ? &handled_by : &by_default, NULL) == 0);
        for (volatile unsigned spin = 0; spin < round % 97 * 8; spin++) {
        }
    }
    return arg;
}

static int toggle_row(void) {
    CHECK(pipe(toggle_pipe) == 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        /* A group of its own under a parent of another one: a stop signal with its default action
         * stops it. */
        CHECK(setpgid(0, 0) == 0);
        toggle_main = pthread_self();
        struct sigaction handled_by = {.sa_handler = toggle_handler, .sa_flags = SA_RESTART};
        CHECK(sigaction(SIGTSTP, &handled_by, NULL) == 0);
        /* The first real-time thread names the CPU of the library's thread: CPU 0, apart from
         * the thread that changes the action. */
        thread_on(idle_for, (void *)(intptr_t)1, 5, 0);
        toggle_changer = thread_on(toggle_actions, NULL, 10, 1);
        sleep_ms(20);
        CHECK(write(ready[1], "r", 1) == 1);
        for (;;) pause();
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    int stops = 0, handlers = 0, foreign = 0, lost = 0;
    for (int i = 0; i < TOGGLE_SIGNALS && !foreign && !lost; i++) {
        CHECK(kill(child, SIGTSTP) == 0);
        long long limit = now() + 500 * MS;
        for (;;) {
            int status = 0;
            pid_t waited = waitpid(child, &status, WUNTRACED | WNOHANG);
            CHECK(waited >= 0);
            if (waited == child) {
                CHECK(WIFSTOPPED(status));
                stops++;
                CHECK(kill(child, SIGCONT) == 0);
                break;
            }
            struct pollfd fd = {.fd = toggle_pipe[0], .events = POLLIN};
            if (poll(&fd, 1, 1) == 1) {
                CHECK(read(toggle_pipe[0], &byte, 1) == 1);
                if (byte == 'p') handlers++;
                else foreign++;
                break;
            }
            if (now() > limit) {
                lost++;
                break;
            }
        }
    }
    printf("signal: toggle: %d stops, %d handlers on threads of the program, %d on another thread, %d lost\n",
           stops, handlers, foreign, lost);
    CHECK(kill(child, SIGKILL) == 0);
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    return !(foreign == 0 && lost == 0 && stops > 0 && handlers > 0);
}

/* Queued values of SIGRTMIN, a real-time signal, whose default action ends the process. */
static int value_pipe[2];

static void value_handler(int signal, siginfo_t *info, void *context) {
    (void)signal;
    (void)context;
    int value = info->si_value.sival_int;
    (void)!write(value_pipe[1], &value, sizeof value);
}

static void rt_action(void (*handler)(int, siginfo_t *, void *), void (*plain)(int)) {
    struct sigaction action = {.sa_flags = SA_RESTART};
    if (handler != NULL) {
        action.sa_sigaction = handler;
        action.sa_flags |= SA_SIGINFO;
    } else {
        action.sa_handler = plain;
    }
    CHECK(sigaction(SIGRTMIN, &action, NULL) == 0);
}

/* The next value the child's handler wrote, -1 after `ms` without one. */
static int next_value(int ms) {
    struct pollfd fd = {.fd = value_pipe[0], .events = POLLIN};
    int value = -1;
    if (poll(&fd, 1, ms) != 1 || read(value_pipe[0], &value, sizeof value) != sizeof value) return -1;
    return value;
}

static int send_rt(pid_t child, int value) {
    union sigval v = {.sival_int = value};
    return sigqueue(child, SIGRTMIN, v);
}

/* What runs in the library's thread between its first look at the default action of SIGRTMIN
 * and its claim: another action by then. */
#ifdef SIGNAL_ROWS
extern void stafeto_probe_router_claim_hook(void (*hook)(void));
#else
/* The program without the rows of the signals runs none and has no hook in the library. */
static void stafeto_probe_router_claim_hook(void (*hook)(void)) {
    (void)hook;
}
#endif

static void hook_catches(void) {
    rt_action(value_handler, NULL);
}

static void hook_ignores(void) {
    rt_action(NULL, SIG_IGN);
}

/* A child whose library's thread sees SIGRTMIN at its default action and finds `hook`'s action
 * at the claim. `hook` NULL: the default stays. */
static pid_t hooked_child(void (*hook)(void), int ready) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (child != 0) return child;
    thread_on(idle_for, (void *)(intptr_t)1, 5, 0);
    if (hook != NULL) stafeto_probe_router_claim_hook(hook);
    /* The helper ends first: one thread takes the values, so their order is the queue's. */
    sleep_ms(20);
    CHECK(write(ready, "r", 1) == 1);
    if (hook == hook_ignores) {
        sleep_ms(100);
        rt_action(value_handler, NULL);
        CHECK(write(ready, "r", 1) == 1);
    }
    for (;;) pause();
}

static int rt_hook_row(void) {
    own_priority(32);
    CHECK(pipe(value_pipe) == 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    char byte;
    int status = 0, bad = 0;

    /* A handler by the claim: the handler gets every value, in order. */
    pid_t child = hooked_child(hook_catches, ready[1]);
    CHECK(read(ready[0], &byte, 1) == 1);
    for (int v = 1; v <= 3; v++) CHECK(send_rt(child, v) == 0);
    for (int v = 1; v <= 3; v++) {
        int got = next_value(1000);
        if (got != v) {
            printf("signal: rt-hook: handler installed at the claim: expected value %d, got %d\n", v, got);
            bad = 1;
            break;
        }
    }
    if (!bad && next_value(100) >= 0) {
        printf("signal: rt-hook: handler installed at the claim: a value after the last\n");
        bad = 1;
    }
    CHECK(kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);

    /* Ignored by the claim: that value goes, later ones come to the handler. */
    child = hooked_child(hook_ignores, ready[1]);
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(send_rt(child, 1) == 0);
    CHECK(read(ready[0], &byte, 1) == 1);
    for (int v = 10; v <= 12; v++) CHECK(send_rt(child, v) == 0);
    for (int v = 10; v <= 12; v++) {
        int got = next_value(1000);
        if (got != v) {
            printf("signal: rt-hook: ignored at the claim: expected value %d, got %d\n", v, got);
            bad = 1;
            break;
        }
    }
    if (!bad && next_value(100) >= 0) {
        printf("signal: rt-hook: ignored at the claim: a value after the last\n");
        bad = 1;
    }
    CHECK(kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);

    /* The default still: the process ends by the signal. */
    child = hooked_child(NULL, ready[1]);
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(send_rt(child, 1) == 0);
    CHECK(waitpid(child, &status, 0) == child);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGRTMIN) {
        printf("signal: rt-hook: the default action gave status %#x\n", status);
        bad = 1;
    }
    return bad;
}

/* On two CPUs a thread changes the action of SIGRTMIN while another program queues values.
 * Against the default the sender waits for each value to be handled or for the child's end: the
 * handler gets them in order and the value that ends a child is the one after the last handled.
 * Against SIG_IGN a value may go, and those handled grow. */
#define RT_CHILDREN 12
#define RT_VALUES 100

static volatile sig_atomic_t changer_stop;

static void stop_changer(int signal) {
    (void)signal;
    changer_stop = 1;
}

static void *change_rt_action(void *other) {
    /* The main thread alone takes the values, so their order is the queue's. */
    mask(SIG_BLOCK, SIGRTMIN);
    for (unsigned round = 0; !changer_stop; round++) {
        if (round % 2) rt_action(value_handler, NULL);
        else rt_action(NULL, other != NULL ? SIG_IGN : SIG_DFL);
        for (volatile unsigned spin = 0; spin < round % 97 * 8; spin++) {
        }
    }
    rt_action(value_handler, NULL);
    CHECK(write(value_pipe[1], &(int){0}, sizeof(int)) == sizeof(int));
    for (;;) pause();
    return NULL;
}

static pid_t changing_child(int ignore, int ready) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (child != 0) return child;
    struct sigaction stop = {.sa_handler = stop_changer, .sa_flags = SA_RESTART};
    CHECK(sigaction(SIGUSR2, &stop, NULL) == 0);
    rt_action(value_handler, NULL);
    thread_on(idle_for, (void *)(intptr_t)1, 5, 0);
    thread_on(change_rt_action, ignore ? &value_pipe : NULL, 10, 1);
    sleep_ms(10);
    CHECK(write(ready, "r", 1) == 1);
    for (;;) pause();
}

/* Whether the handled value `got` may come after `last`; it says what came when not. */
static int follows(int got, int last, int ignore) {
    if (ignore ? got > last : got == last + 1) return 1;
    printf("signal: rt-toggle: value %d after %d\n", got, last);
    return 0;
}

static int rt_toggle_row(void) {
    own_priority(32);
    CHECK(pipe(value_pipe) == 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    char byte;
    int status = 0, ends = 0, handled_values = 0, bad = 0;
    for (int round = 0; round <= RT_CHILDREN && !bad; round++) {
        int ignore = round == RT_CHILDREN;
        pid_t child = changing_child(ignore, ready[1]);
        CHECK(read(ready[0], &byte, 1) == 1);
        int last = 0, ended = 0, sent = 0;
        while (sent < RT_VALUES && !ended && !bad) {
            CHECK(send_rt(child, ++sent) == 0);
            long long until = now() + (ignore ? 2 : 1000) * MS;
            while (!bad && last != sent && !ended && now() < until) {
                int got = next_value(1);
                if (got > 0) {
                    bad = !follows(got, last, ignore);
                    last = got;
                    handled_values++;
                }
                pid_t waited = waitpid(child, &status, WNOHANG);
                CHECK(waited >= 0);
                ended = waited == child;
            }
            if (!bad && !ignore && !ended && last != sent) {
                printf("signal: rt-toggle: value %d went\n", sent);
                bad = 1;
            }
        }
        if (ended) {
            ends++;
            for (int got; !bad && (got = next_value(0)) >= 0;) {
                if (got == 0) continue;
                bad = !follows(got, last, ignore);
                last = got;
                handled_values++;
            }
            if (!bad && (ignore || !WIFSIGNALED(status) || WTERMSIG(status) != SIGRTMIN || last != sent - 1)) {
                printf("signal: rt-toggle: status %#x after value %d, value %d sent\n", status, last, sent);
                bad = 1;
            }
        } else if (!bad) {
            /* The action stays a handler from here: what is queued comes, and a value after it. */
            CHECK(kill(child, SIGUSR2) == 0);
            sleep_ms(50);
            CHECK(send_rt(child, 1000) == 0);
            while (!bad && last != 1000) {
                int got = next_value(1000);
                if (got == 0) continue;
                if (got == 1000) bad = !ignore && last != RT_VALUES;
                else bad = got < 0 || !follows(got, last, ignore);
                if (bad) printf("signal: rt-toggle: value %d after %d at the end\n", got, last);
                last = got;
            }
        }
        if (!ended) CHECK(kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);
        while (next_value(0) >= 0) {
        }
    }
    printf("signal: rt-toggle: %d values handled, %d children ended by the signal\n", handled_values, ends);
    return bad || handled_values == 0 || ends == 0;
}

static int stop_row(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        path_mode = TIMER_SIGWAIT;
        path_go = 1;
        mask(SIG_BLOCK, SIGUSR1);
        path_end = now() + 600 * MS;
        pthread_t receiver = thread_on(receive_signals, NULL, 32, 0);
        CHECK(pthread_join(receiver, NULL) == 0);
        printf("signal: stop: %d taken around a stop of 200 ms\n", path_taken);
        exit(path_taken < 25);
    }
    int status = 0;
    sleep_ms(200);
    CHECK(kill(child, SIGSTOP) == 0);
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status));
    sleep_ms(200);
    CHECK(kill(child, SIGCONT) == 0);
    return !passed(child);
}

/* Threads asleep, each in its own way, while timer signals go to the process. */
static int sleeper_error[4];
static long long sleeper_late[4];
static int sleeper_pipe[2];

static void *sleeper(void *arg) {
    long kind = (long)(intptr_t)arg;
    mask(SIG_BLOCK, SIGUSR1);
    long long end = now() + 300 * MS;
    struct timespec until, wait = {0, 300 * MS};
    CHECK(clock_gettime(CLOCK_REALTIME, &until) == 0);
    until.tv_nsec += 300 * MS;
    if (until.tv_nsec >= 1000 * MS) {
        until.tv_nsec -= 1000 * MS;
        until.tv_sec++;
    }
    int error = 0;
    char c;
    if (kind == 0) error = nanosleep(&wait, NULL) == 0 ? 0 : errno;
    if (kind == 1) {
        sem_t semaphore;
        CHECK(sem_init(&semaphore, 0, 0) == 0);
        error = sem_timedwait(&semaphore, &until) == 0 ? -1 : errno == ETIMEDOUT ? 0 : errno;
    }
    if (kind == 2) {
        pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
        CHECK(pthread_mutex_lock(&m) == 0);
        error = pthread_cond_timedwait(&condition, &m, &until);
        if (error == ETIMEDOUT) error = 0;
    }
    if (kind == 3) error = read(sleeper_pipe[0], &c, 1) == 1 ? 0 : errno;
    sleeper_error[kind] = error;
    sleeper_late[kind] = kind == 3 ? 0 : now() - end;
    return NULL;
}

static int eintr_row(void) {
    struct sigaction action = {.sa_handler = count_signal};
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(pipe(sleeper_pipe) == 0);
    pthread_t threads[4];
    for (long kind = 0; kind < 4; kind++) threads[kind] = fifo_thread(sleeper, (void *)(intptr_t)kind, SENDER);
    timer_t timer;
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    struct itimerspec spec = {{0, 2 * MS}, {0, 2 * MS}};
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0 && timer_settime(timer, 0, &spec, NULL) == 0);
    long long end = now() + 310 * MS;
    /* The main thread alone lets the signal through: its own sleep ends with it. */
    struct timespec nap = {0, 5000000};
    while (now() < end) nanosleep(&nap, NULL);
    CHECK(timer_delete(timer) == 0);
    CHECK(write(sleeper_pipe[1], "x", 1) == 1);
    int bad = 0;
    for (int kind = 0; kind < 4; kind++) {
        CHECK(pthread_join(threads[kind], NULL) == 0);
        bad += sleeper_error[kind] != 0 || sleeper_late[kind] > MS;
        printf("signal: eintr: sleeper %d: error %d, late %lld us\n", kind, sleeper_error[kind],
               sleeper_late[kind] / 1000);
    }
    printf("signal: eintr: %d signals handled\n", handled);
    return bad != 0 || handled < 50;
}

static void *quick(void *arg) { return arg; }

/* Raises `thread`, then lowers it, while it may be ending. */
static void raise_and_lower(pthread_t thread) {
    struct sched_param high = {.sched_priority = 32}, other = {0};
    int error = pthread_setschedparam(thread, SCHED_FIFO, &high);
    CHECK(error == 0 || error == ESRCH);
    error = pthread_setschedparam(thread, SCHED_OTHER, &other);
    CHECK(error == 0 || error == ESRCH);
}

/* The first real-time policy of a process is given to a thread that ends, in a
 * fresh program each time; then many threads of one program. */
static int ends_row(void) {
    for (int round = 0; round < 20; round++) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            pthread_t t;
            CHECK(pthread_create(&t, NULL, quick, NULL) == 0);
            for (int i = 0; i < round % 4; i++) sched_yield();
            raise_and_lower(t);
            CHECK(pthread_join(t, NULL) == 0);
            _exit(0);
        }
        CHECK(passed(child));
    }
    for (int round = 0; round < 200; round++) {
        pthread_t t;
        CHECK(pthread_create(&t, NULL, quick, NULL) == 0);
        for (int i = 0; i < round % 3; i++) sched_yield();
        raise_and_lower(t);
        CHECK(pthread_join(t, NULL) == 0);
    }
    return path_row("ends", TIMER_SIGWAIT, 0, 32, ONE_CPU_LIMIT, AT_START);
}

static sem_t full_release;

static void *wait_for_release(void *arg) {
    while (sem_wait(&full_release) != 0) {
    }
    return arg;
}

/* Threads until the process takes no more: how many it made. */
static int fill(pthread_t *threads, int room) {
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setstacksize(&attr, PTHREAD_STACK_MIN) == 0);
    CHECK(pthread_attr_setguardsize(&attr, 0) == 0);
    int made = 0, error = 0;
    while (made < room && (error = pthread_create(&threads[made], &attr, wait_for_release, NULL)) == 0) made++;
    printf("signal: full: %d threads beside main, then error %d\n", made, error);
    CHECK(error == EAGAIN);
    CHECK(pthread_attr_destroy(&attr) == 0);
    return made;
}

static void release_all(pthread_t *threads, int made) {
    for (int i = 0; i < made; i++) CHECK(sem_post(&full_release) == 0);
    for (int i = 0; i < made; i++) CHECK(pthread_join(threads[i], NULL) == 0);
}

/* As many threads as the process can have, 63 beside main; then one of them takes a real-time
 * policy, and after they ended a real-time thread gets its signals in time. With the library's
 * thread made the process has 62 beside main. */
static int full_row(void) {
    static pthread_t threads[70];
    CHECK(sem_init(&full_release, 0, 0) == 0);
    int made = fill(threads, 70);
    CHECK(made == 63);
    struct sched_param high = {.sched_priority = 5};
    CHECK(pthread_setschedparam(threads[0], SCHED_FIFO, &high) == 0);
    struct sigaction action = {.sa_handler = count_signal};
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    CHECK(kill(getpid(), SIGUSR2) == 0);
    sleep_ms(20);
    CHECK(handled == 1);
    release_all(threads, made);
    if (path_row("full", TIMER_SIGWAIT, 0, 32, ONE_CPU_LIMIT, AT_START) != 0) return 1;
    sleep_ms(50);
    made = fill(threads, 70);
    release_all(threads, made);
    return made != 62;
}

/* A higher thread on the busy CPU 1 made first, the receiver on the free CPU 0. */
static int high_router_row(void) {
    pthread_t idle = thread_on(idle_for, (void *)(intptr_t)900, 32, 1);
    sleep_ms(20);
    path_mode = TIMER_SIGWAIT;
    path_go = 1;
    mask(SIG_BLOCK, SIGUSR1);
    path_end = now() + WINDOW;
    pthread_t receiver = thread_on(receive_signals, NULL, 31, 0);
    while (!path_ready) sleep_until(now() + MS);
    pthread_t spin = thread_on(spin_for, (void *)(intptr_t)750, 32, 1);
    pthread_t busy = thread_on(busy_until_end, NULL, 10, 0);
    CHECK(pthread_join(receiver, NULL) == 0 && pthread_join(busy, NULL) == 0);
    CHECK(pthread_join(spin, NULL) == 0 && pthread_join(idle, NULL) == 0);
    printf("signal: high-router: %d taken, worst %lld us\n", path_taken, path_worst / 1000);
    return !(path_taken >= LEAST_TAKEN && path_worst <= TWO_CPU_LIMIT);
}

/* The program of `lowered`: started at SCHED_FIFO 20, so its ceiling is low. */
static int low_program(void) {
    struct sched_param other = {0};
    CHECK(pthread_setschedparam(pthread_self(), SCHED_OTHER, &other) == 0);
    return path_row("lowered", TIMER_SIGWAIT, 0, 20, TWO_CPU_LIMIT, AT_START);
}

static int lowered_row(void) {
    char *spin[] = {"procs-child", "row", "spin-program", NULL}, *low[] = {"procs-child", "row", "low-program", NULL};
    use_cpus(1, 1);
    pid_t spinner = spawn_row(spin, 0);
    use_cpus(0, 0);
    pid_t program = spawn_row(low, 20);
    use_cpus(0, cpus() - 1);
    int ok = passed(program);
    CHECK(passed(spinner));
    return !ok;
}

static int spin_program(void) {
    own_priority(32);
    sleep_ms(100);
    spin_for((void *)(intptr_t)900);
    return 0;
}

static volatile long long sent_at, open_worst;
static volatile int open_waited;

static void open_late(void) {
    long long late = now() - sent_at;
    if (late > open_worst) open_worst = late;
}

static void open_handler(int signal) {
    (void)signal;
    handled++;
    open_late();
}

static void *open_waiter(void *arg) {
    sigset_t set = set_of(SIGUSR1);
    while (now() < path_end) {
        struct timespec t = {0, 100 * MS};
        if (sigtimedwait(&set, NULL, &t) == SIGUSR1) {
            open_waited++;
            open_late();
        }
    }
    return arg;
}

static int open_row(void) {
    struct sigaction action = {.sa_handler = open_handler};
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    mask(SIG_BLOCK, SIGUSR1);
    path_end = now() + 1200 * MS;
    pthread_t high = thread_on(open_thread, NULL, 31, 1), low = thread_on(open_waiter, NULL, 10, 0);
    sleep_ms(20);
    pthread_t spin = thread_on(spin_for, (void *)(intptr_t)900, 32, 1);
    sleep_ms(20);
    for (int i = 0; i < 20; i++) {
        sent_at = now();
        CHECK(kill(getpid(), SIGUSR1) == 0);
        sleep_ms(20);
    }
    CHECK(pthread_join(low, NULL) == 0 && pthread_join(high, NULL) == 0 && pthread_join(spin, NULL) == 0);
    printf("signal: open: sigwait of the lower thread took %d, the handler of the higher one %d, worst %lld us\n",
           open_waited, handled, open_worst / 1000);
    return !(open_waited == 20 && handled == 0 && open_worst <= TWO_CPU_LIMIT);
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

/* The rows past-*: a thread of pthread_create that ends by the call of `rt` (main.rs), without
 * pthread_exit, leaves the process as a thread does. Each scenario runs in a child of fork whose end
 * the row waits for. The child's status is 23 only when the library ended the process with its last
 * thread, which runs the atexit handlers. */
extern _Noreturn void recipe_end_thread(void);
static volatile int past_armed, past_alarms;

static void past_ran_atexit(void) {
    if (past_armed) _exit(23);
}

static int past_ends(void (*body)(void)) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(atexit(past_ran_atexit) == 0);
        body();
        _exit(3);
    }
    int status = 0;
    pid_t got;
    long long until = now() + 2000 * MS;
    while ((got = waitpid(child, &status, WNOHANG)) == 0 && now() < until) sleep_ms(5);
    if (got == 0) {
        CHECK(kill(child, SIGKILL) == 0 && waitpid(child, &status, 0) == child);
        printf("signal: the process did not end with its last thread\n");
        return 1;
    }
    CHECK(got == child);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 23) {
        printf("signal: the process ended with status %d\n", status);
        return 1;
    }
    return 0;
}

static void *past_after(void *arg) {
    sleep_ms((int)(intptr_t)arg);
    recipe_end_thread();
}

static pthread_t past_thread(void *(*body)(void *), void *arg, int detached) {
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, body, arg) == 0);
    if (detached) CHECK(pthread_detach(thread) == 0);
    return thread;
}

/* The threads of the process that /proc/<pid>/task lists. */
static int past_tasks(void) {
    char name[48];
    snprintf(name, sizeof name, "/proc/%d/task", (int)getpid());
    DIR *dir = opendir(name);
    CHECK(dir != NULL);
    int count = 0;
    for (struct dirent *entry; (entry = readdir(dir)) != NULL;)
        count += entry->d_name[0] != '.';
    CHECK(closedir(dir) == 0);
    return count;
}

/* A detached thread ends first; main is the last thread. */
static void past_detached_body(void) {
    int before = past_tasks();
    past_thread(past_after, (void *)0, 1);
    sleep_ms(100);
    if (past_tasks() != before) {
        printf("signal: the ended thread is still listed\n");
        return;
    }
    past_armed = 1;
    pthread_exit(NULL);
}

/* Main leaves first; the thread that ends by the call of `rt` is the last one. */
static void past_last_body(void) {
    past_thread(past_after, (void *)100, 1);
    past_armed = 1;
    pthread_exit(NULL);
}

static volatile int past_join_back;

static void *past_joiner(void *arg) {
    pthread_join((pthread_t)arg, NULL);
    past_join_back = 1;
    return NULL;
}

/* A joinable thread gives no value: its joiner waits until it is cancelled. */
static void past_joinable_body(void) {
    pthread_t ended = past_thread(past_after, (void *)0, 0);
    sleep_ms(50);
    /* A signal to the ended thread alone is discarded. */
    if (pthread_kill(ended, SIGUSR1) != 0) return;
    pthread_t joiner = past_thread(past_joiner, (void *)ended, 0);
    sleep_ms(100);
    void *value = NULL;
    if (past_join_back || pthread_cancel(joiner) != 0 || pthread_join(joiner, &value) != 0 ||
        value != PTHREAD_CANCELED)
        return;
    past_armed = 1;
    pthread_exit(NULL);
}

static void *past_forks(void *arg) {
    (void)arg;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        /* The only thread of the child attached anew. */
        past_armed = 1;
        recipe_end_thread();
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    return WIFEXITED(status) && WEXITSTATUS(status) == 23 ? (void *)1 : NULL;
}

static void past_fork_body(void) {
    void *ok = NULL;
    if (pthread_join(past_thread(past_forks, NULL, 0), &ok) != 0 || !ok) return;
    past_armed = 1;
    pthread_exit(NULL);
}

static void past_alarm(int signal) {
    (void)signal;
    past_alarms++;
}

/* Sends a timer's signal to the process and waits for the handler. */
static void *past_listener(void *arg) {
    (void)arg;
    sleep_ms(100);
    struct itimerval in = {.it_value = {.tv_usec = 20000}};
    CHECK(setitimer(ITIMER_REAL, &in, NULL) == 0);
    /* The handler ends the sleep under way with EINTR. */
    struct timespec step = {0, 5 * MS};
    for (int i = 0; i < 100 && !past_alarms; i++) (void)nanosleep(&step, NULL);
    if (!past_alarms) _exit(4);
    past_armed = 1;
    return NULL;
}

/* The first real-time thread makes the routing thread of the library, which takes the role from
 * main. The signal of the process goes to no dead thread, though the one that ended had the highest
 * level. */
static void past_routed_body(void) {
    struct sigaction on = {.sa_handler = past_alarm};
    CHECK(sigaction(SIGALRM, &on, NULL) == 0);
    fifo_thread(past_after, (void *)50, 20);
    fifo_thread(past_listener, NULL, 10);
    pthread_exit(NULL);
}

/* Two threads of the default policy, so there is no routing thread: main leaves, the thread made
 * first gets the role, ends by the call of `rt` and hands it to the second. */
static void past_router_body(void) {
    struct sigaction on = {.sa_handler = past_alarm};
    CHECK(sigaction(SIGALRM, &on, NULL) == 0);
    past_thread(past_after, (void *)60, 1);
    past_thread(past_listener, NULL, 1);
    sleep_ms(20);
    pthread_exit(NULL);
}

extern void stafeto_probe_leaving_hook(void (*hook)(void));
extern void stafeto_probe_exit_hook(void (*hook)(void));
extern size_t stafeto_probe_owned_opens(void);

static void past_end_in_handler(int signal) {
    (void)signal;
    recipe_end_thread();
}

static void past_kill_self(void) {
    CHECK(pthread_kill(pthread_self(), SIGUSR1) == 0);
}

static void *past_exits(void *arg) {
    stafeto_probe_leaving_hook(past_kill_self);
    pthread_exit(arg);
}

/* A handler that runs in pthread_exit, before the thread blocked its signals, ends the thread by
 * the call of `rt`. */
static void past_leaving_body(void) {
    struct sigaction on = {.sa_handler = past_end_in_handler};
    CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    past_thread(past_exits, NULL, 1);
    sleep_ms(100);
    past_armed = 1;
    pthread_exit(NULL);
}

static void *past_ends_twice(void *arg) {
    stafeto_probe_exit_hook(past_kill_self);
    recipe_end_thread();
    return arg;
}

/* A handler that runs in the exit hook, before the thread blocked its signals, ends the thread
 * again: the hook is still there and the inner end runs all of it. */
static void past_hook_body(void) {
    struct sigaction on = {.sa_handler = past_end_in_handler};
    CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    past_thread(past_ends_twice, NULL, 1);
    sleep_ms(100);
    past_armed = 1;
    pthread_exit(NULL);
}

#define PAST_FIFO "/tmp/past-fifo"

static void *past_opens(void *arg) {
    open(PAST_FIFO, O_RDONLY);
    _exit(24);
    return arg;
}

/* A handler ends a thread inside an open of a FIFO that has no writer: the record of the open
 * has no owner after it, with no thread made or joined in between. */
static void past_open_body(void) {
    struct sigaction on = {.sa_handler = past_end_in_handler};
    CHECK(sigaction(SIGUSR1, &on, NULL) == 0);
    CHECK(mkfifo(PAST_FIFO, 0600) == 0);
    pthread_t opener = past_thread(past_opens, NULL, 1);
    sleep_ms(50);
    CHECK(stafeto_probe_owned_opens() == 1);
    CHECK(pthread_kill(opener, SIGUSR1) == 0);
    sleep_ms(50);
    CHECK(stafeto_probe_owned_opens() == 0);
    past_armed = 1;
    pthread_exit(NULL);
}

#define PAST_ATEXIT_FILE "/tmp/past-atexit"

/* A handler of exit(0) that the end of the last thread runs: it opens and removes a file. */
static void past_files_at_exit(void) {
    if (!past_armed) return;
    int fd = open(PAST_ATEXIT_FILE, O_CREAT | O_WRONLY, 0600);
    if (fd < 0 || close(fd) != 0 || unlink(PAST_ATEXIT_FILE) != 0) {
        printf("signal: a handler of exit has no files, errno %d\n", errno);
        fflush(stdout);
        _exit(25);
    }
}

static void past_atexit_end_body(void) {
    CHECK(atexit(past_files_at_exit) == 0);
    past_armed = 1;
    recipe_end_thread();
}

static void past_atexit_exit_body(void) {
    CHECK(atexit(past_files_at_exit) == 0);
    past_armed = 1;
    pthread_exit(NULL);
}

static int run(const char *row) {
    if (strcmp(row, "queued") == 0) return two_waiters(row, 1, SIGRTMIN, SIGRTMIN);
    if (strcmp(row, "two-signals") == 0) return two_waiters(row, 2, SIGRTMIN, SIGRTMIN + 1);
    if (strcmp(row, "longjmp") == 0) return longjmp_row();
    if (strcmp(row, "cancel") == 0) return cancel_row();
    if (strcmp(row, "polled") == 0) return polled_row();
    if (strcmp(row, "worker-term") == 0) return worker_row(SIGTERM);
    if (strcmp(row, "worker-chld") == 0) return worker_row(SIGCHLD);
    for (int mode = TIMER_SIGWAIT; mode <= NANOSLEEP; mode++)
        if (strcmp(row, path_names[mode]) == 0) return path_row(row, mode, 0, 32, ONE_CPU_LIMIT, AT_START);
    for (int mode = TIMER_SIGWAIT; mode <= NANOSLEEP; mode++)
        for (int cpu = 0; cpu < 2; cpu++) {
            char name[40];
            snprintf(name, sizeof name, "cpu%d-%s", cpu, path_names[mode]);
            if (strcmp(row, name) == 0) return path_row(row, mode, cpu, 32, TWO_CPU_LIMIT, AT_START);
        }
    if (strcmp(row, "raise-self") == 0) return path_row(row, TIMER_SIGWAIT, 0, 32, ONE_CPU_LIMIT, BY_ITSELF);
    if (strcmp(row, "raise-other") == 0) return path_row(row, TIMER_SIGWAIT, 0, 32, ONE_CPU_LIMIT, BY_MAIN);
    if (strcmp(row, "fork") == 0) return fork_row();
    if (strcmp(row, "exec") == 0) return end_row(0);
    if (strcmp(row, "abort") == 0) return end_row(1);
    if (strcmp(row, "main-end") == 0) return main_end_row();
    if (strcmp(row, "toggle") == 0) return toggle_row();
    if (strcmp(row, "rt-hook") == 0) return rt_hook_row();
    if (strcmp(row, "rt-toggle") == 0) return rt_toggle_row();
    if (strcmp(row, "stop") == 0) return stop_row();
    if (strcmp(row, "term") == 0) return default_row(SIGTERM);
    if (strcmp(row, "tstp") == 0) return default_row(SIGTSTP);
    if (strcmp(row, "rt-main") == 0) return rt_main_row();
    if (strcmp(row, "highest") == 0) return highest_row();
    if (strcmp(row, "eintr") == 0) return eintr_row();
    if (strcmp(row, "ends") == 0) return ends_row();
    if (strcmp(row, "past-detached") == 0) return past_ends(past_detached_body);
    if (strcmp(row, "past-joinable") == 0) return past_ends(past_joinable_body);
    if (strcmp(row, "past-last") == 0) return past_ends(past_last_body);
    if (strcmp(row, "past-fork") == 0) return past_ends(past_fork_body);
    if (strcmp(row, "past-routed") == 0) return past_ends(past_routed_body);
    if (strcmp(row, "past-router") == 0) return past_ends(past_router_body);
    if (strcmp(row, "past-leaving") == 0) return past_ends(past_leaving_body);
    if (strcmp(row, "past-hook") == 0) return past_ends(past_hook_body);
    if (strcmp(row, "past-open") == 0) return past_ends(past_open_body);
    if (strcmp(row, "past-atexit-end") == 0) return past_ends(past_atexit_end_body);
    if (strcmp(row, "past-atexit-exit") == 0) return past_ends(past_atexit_exit_body);
    if (strcmp(row, "full") == 0) return full_row();
    if (strcmp(row, "high-router") == 0) return high_router_row();
    if (strcmp(row, "lowered") == 0) return lowered_row();
    if (strcmp(row, "low-program") == 0) return low_program();
    if (strcmp(row, "spin-program") == 0) return spin_program();
    if (strcmp(row, "open") == 0) return open_row();
    CHECK(0);
    return 2;
}

int signal_rows(int argc, char **argv) {
    static const char *const one[] = {
        "queued", "two-signals", "longjmp", "worker-term",
        "worker-chld", "cancel", "polled", "timer-sigwait", "timer-handler", "timer-signalfd", "itimer",
        "kill", "sigqueue", "pthread-kill", "nanosleep", "raise-self", "raise-other", "fork", "exec",
        "abort", "main-end", "stop", "term", "tstp", "rt-main", "highest", "eintr", "ends", "full", "rt-hook",
        "past-detached", "past-joinable", "past-last", "past-fork", "past-routed", "past-router",
        "past-leaving",
        "past-hook",
        "past-open",
        "past-atexit-end",
        "past-atexit-exit",
    };
    static const char *const two[] = {
        "cpu0-timer-sigwait", "cpu0-timer-handler", "cpu0-timer-signalfd", "cpu0-itimer", "cpu0-kill",
        "cpu0-sigqueue", "cpu1-timer-sigwait", "cpu1-timer-handler", "cpu1-timer-signalfd",
        "cpu1-itimer", "cpu1-kill", "cpu1-sigqueue", "high-router", "lowered", "open", "toggle", "rt-toggle",
    };
    if (argc > 5 && strcmp(argv[1], "sender") == 0)
        return sender_program(atoi(argv[2]), atoll(argv[3]), atoll(argv[4]), argv[5][0] == 'q');
    if (argc > 3 && strcmp(argv[1], "send") == 0) return send_later(atoi(argv[2]), atoi(argv[3]));
    if (argc > 1 && strcmp(argv[1], "quit") == 0) return 0;
    if (argc > 2 && strcmp(argv[1], "row") == 0) return run(argv[2]);
    const char *const *rows = cpus() > 1 ? two : one;
    unsigned count = cpus() > 1 ? sizeof two / sizeof *two : sizeof one / sizeof *one;
    int failed = 0;
    for (unsigned i = 0; i < count; i++) {
        char *child[] = {"procs-child", "row", (char *)rows[i], NULL};
        pid_t pid;
        int status = 0, got;
        /* The main thread of the row starts on CPU 0. */
        use_cpus(0, 0);
        CHECK(posix_spawn(&pid, "/bin/procs-child", NULL, NULL, child, environ) == 0);
        use_cpus(0, cpus() - 1);
        /* A row that stands still fails alone. */
        long long until = now() + 8000 * MS;
        while ((got = waitpid(pid, &status, WNOHANG)) == 0 && now() < until) sleep_ms(5);
        if (got == 0) {
            printf("signal: row %s hangs\n", rows[i]);
            CHECK(kill(pid, SIGKILL) == 0 && waitpid(pid, &status, 0) == pid);
        }
        int ok = got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("signal: row %s: %s\n", rows[i], ok ? "ok" : "FAILED");
        failed += !ok;
    }
    if (!failed) printf("signal: ok on %d CPUs\n", cpus());
    return failed != 0;
}
