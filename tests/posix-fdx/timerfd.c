/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* timerfd: a timer read through a descriptor (timerfd_create(2)). The rows judge counts and
 * order; a bound on a duration is wide (a loaded runner stalls the probe), and no fixed sleep
 * decides an outcome (a sleep only gives a deadline time to pass or a thread time to block). */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLOCK_REALTIME_ALARM
#define CLOCK_REALTIME_ALARM 8
#endif
#ifndef CLOCK_BOOTTIME_ALARM
#define CLOCK_BOOTTIME_ALARM 9
#endif

#define MS 1000000LL
#define SEC 1000000000LL
#define NONE ((uint64_t)-1)

static int64_t now(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return (int64_t)t.tv_sec * SEC + t.tv_nsec;
}

static struct timespec span(int64_t ns) {
    struct timespec t = {(time_t)(ns / SEC), (long)(ns % SEC)};
    return t;
}

static int arm(int fd, int flags, int64_t value, int64_t interval) {
    struct itimerspec s = {span(interval), span(value)};
    return timerfd_settime(fd, flags, &s, NULL);
}

/* The count of expirations, or NONE with errno set by the failed read. */
static uint64_t take(int fd) {
    uint64_t v;
    return read(fd, &v, sizeof v) == (ssize_t)sizeof v ? v : NONE;
}

static int eagain(int fd) { return take(fd) == NONE && errno == EAGAIN; }

/* Whether poll finds the descriptor readable within `ms` milliseconds. */
static int readable(int fd, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

static int zero_setting(int fd) {
    struct itimerspec cur;
    memset(&cur, 0x55, sizeof cur);
    return timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec == 0 &&
           cur.it_interval.tv_sec == 0 && cur.it_interval.tv_nsec == 0;
}

static void oneshot(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    if (fd >= 0) {
        int64_t t0 = now(CLOCK_MONOTONIC);
        ok = arm(fd, 0, 20 * MS, 0) == 0 && take(fd) == 1;
        int64_t waited = now(CLOCK_MONOTONIC) - t0;
        /* The blocking read waited for the deadline, and a one-shot timer is spent. */
        ok = ok && waited >= 15 * MS && waited < 10 * SEC && zero_setting(fd);
        ok = ok && fcntl(fd, F_SETFL, O_NONBLOCK) == 0 && eagain(fd);
        close(fd);
    }
    row("timerfd.oneshot", ok);
}

static void periodic_count(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    if (fd >= 0) {
        int64_t t0 = now(CLOCK_MONOTONIC);
        uint64_t sum = 0;
        int armed = arm(fd, 0, 5 * MS, 5 * MS) == 0;
        /* 100 periods: the counts of the reads add up (a late read finds several). */
        while (armed && sum < 100) {
            uint64_t c = take(fd);
            if (c == NONE || c == 0) break;
            sum += c;
        }
        /* A stall of 60 ms misses at least 11 deadlines, which the next read counts. */
        struct timespec stall = span(60 * MS);
        nanosleep(&stall, NULL);
        uint64_t late = take(fd);
        int64_t t1 = now(CLOCK_MONOTONIC);
        /* Never more expirations than periods that fit between the arming and the end. */
        ok = armed && sum >= 100 && late != NONE && late >= 11 &&
             sum + late <= (uint64_t)((t1 - t0) / (5 * MS));
        close(fd);
    }
    row("timerfd.periodic-count", ok);
}

/* The shape libwayland has: the timer expired, nobody read it, a new set takes the readiness
 * away. */
static void settime_resets(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        ok = arm(fd, 0, 1 * MS, 1 * MS) == 0 && readable(fd, 5000);
        ok = ok && arm(fd, 0, 3600 * SEC, 0) == 0;
        ok = ok && !readable(fd, 0) && eagain(fd);
        close(fd);
    }
    row("timerfd.settime-resets", ok);
}

static void disarm(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        /* Disarming clears what expired too, however soon the timer ran out. */
        ok = arm(fd, 0, 1 * MS, 1 * MS) == 0 && arm(fd, 0, 0, 0) == 0;
        ok = ok && !readable(fd, 50) && eagain(fd) && zero_setting(fd);
        close(fd);
    }
    row("timerfd.disarm", ok);
}

static void abstime_monotonic(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    if (fd >= 0) {
        int64_t at = now(CLOCK_MONOTONIC) + 30 * MS;
        ok = arm(fd, TFD_TIMER_ABSTIME, at, 0) == 0 && take(fd) == 1;
        /* Not before the absolute time. */
        ok = ok && now(CLOCK_MONOTONIC) >= at - 1 * MS;
        /* A time already past expires at once: the expiry is made by the timer interrupt, which a
         * virtual machine may deliver a moment after the call, so the poll waits for it. */
        ok = ok && arm(fd, TFD_TIMER_ABSTIME, now(CLOCK_MONOTONIC) - SEC, 0) == 0 && readable(fd, 1000) &&
             take(fd) == 1;
        close(fd);
    }
    row("timerfd.abstime-monotonic", ok);
}

static void abstime_realtime(void) {
    int fd = timerfd_create(CLOCK_REALTIME, 0), ok = 0;
    if (fd >= 0) {
        int64_t at = now(CLOCK_REALTIME) + 30 * MS;
        int64_t t0 = now(CLOCK_MONOTONIC);
        ok = arm(fd, TFD_TIMER_ABSTIME, at, 0) == 0 && take(fd) == 1;
        ok = ok && now(CLOCK_REALTIME) >= at - 10 * MS && now(CLOCK_MONOTONIC) - t0 < 10 * SEC;
        ok = ok && arm(fd, TFD_TIMER_ABSTIME, now(CLOCK_REALTIME) - SEC, 0) == 0 && readable(fd, 1000) &&
             take(fd) == 1;
        close(fd);
    }
    row("timerfd.abstime-realtime", ok);
}

static void gettime_relative(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    struct itimerspec cur;
    if (fd >= 0) {
        /* A relative setting reports the time left, the period as it was set. */
        ok = arm(fd, 0, 10 * SEC, 2 * SEC) == 0 && timerfd_gettime(fd, &cur) == 0;
        int64_t left = cur.it_value.tv_sec * SEC + cur.it_value.tv_nsec;
        ok = ok && left > 1 * SEC && left <= 10 * SEC && cur.it_interval.tv_sec == 2 &&
             cur.it_interval.tv_nsec == 0;
        /* An absolute setting reports the time left as well, never the absolute time. */
        ok = ok && arm(fd, TFD_TIMER_ABSTIME, now(CLOCK_MONOTONIC) + 10 * SEC, 0) == 0 &&
             timerfd_gettime(fd, &cur) == 0;
        left = cur.it_value.tv_sec * SEC + cur.it_value.tv_nsec;
        ok = ok && left > 1 * SEC && left <= 10 * SEC && cur.it_interval.tv_sec == 0;
        /* The set returns the setting before. */
        struct itimerspec zero = {{0, 0}, {0, 0}}, old;
        memset(&old, 0, sizeof old);
        ok = ok && timerfd_settime(fd, 0, &zero, &old) == 0 && old.it_value.tv_sec > 0 &&
             old.it_value.tv_sec <= 10;
        close(fd);
    }
    row("timerfd.gettime-relative", ok);
}

static void short_buffer(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    if (fd >= 0) {
        char small[7] = {0};
        /* The size is judged before the state: a blocking read of a timer nobody armed fails at
         * once and does not wait. */
        ok = read(fd, small, sizeof small) == -1 && errno == EINVAL;
        ok = ok && read(fd, small, 0) == -1 && errno == EINVAL;
        close(fd);
    }
    row("timerfd.short-buffer-einval", ok);
}

static void errors(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        struct itimerspec s = {{0, 0}, {0, 1000000000L}};
        ok = timerfd_settime(fd, 0, &s, NULL) == -1 && errno == EINVAL;
        s.it_value.tv_nsec = 0;
        s.it_interval.tv_nsec = -1;
        ok = ok && timerfd_settime(fd, 0, &s, NULL) == -1 && errno == EINVAL;
        s.it_interval.tv_nsec = 0;
        s.it_value.tv_sec = -1;
        ok = ok && timerfd_settime(fd, 0, &s, NULL) == -1 && errno == EINVAL;
        s.it_value.tv_sec = 5;
        ok = ok && timerfd_settime(fd, 4, &s, NULL) == -1 && errno == EINVAL;
        ok = ok && timerfd_create(CLOCK_PROCESS_CPUTIME_ID, 0) == -1 && errno == EINVAL;
        ok = ok && timerfd_create(CLOCK_MONOTONIC, 1) == -1 && errno == EINVAL;
        /* A descriptor of another kind, and none. */
        int p[2];
        if (pipe(p) == 0) {
            ok = ok && timerfd_settime(p[0], 0, &s, NULL) == -1 && errno == EINVAL;
            ok = ok && timerfd_gettime(p[0], &s) == -1 && errno == EINVAL;
            close(p[0]);
            close(p[1]);
        } else {
            ok = 0;
        }
        ok = ok && timerfd_settime(-1, 0, &s, NULL) == -1 && errno == EBADF;
        /* A timer takes no write. */
        uint64_t one = 1;
        ok = ok && write(fd, &one, sizeof one) == -1;
        close(fd);
    }
    row("timerfd.errors", ok);
}

/* An edge-triggered record of a periodic timer: each expiry is reported again after a read. */
static void epollet_periodic(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ep = epoll_create1(0), ok = 0;
    if (fd >= 0 && ep >= 0) {
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = fd}}, out[1];
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0 && arm(fd, 0, 5 * MS, 5 * MS) == 0;
        for (int i = 0; ok && i < 8; i++) {
            /* A read empties the count in one call, and the next expiry is a new edge. */
            ok = epoll_wait(ep, out, 1, 5000) == 1 && out[0].data.fd == fd && take(fd) >= 1;
        }
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    row("timerfd.epollet-periodic", ok);
}

/* Closing a timerfd frees its place: far more than the table of the process holds go through it. */
static void release_many(void) {
    int ok = 1, fd;
    for (int i = 0; ok && i < 200; i++) {
        fd = timerfd_create(CLOCK_MONOTONIC, i % 2 ? TFD_NONBLOCK : 0);
        ok = fd >= 0 && arm(fd, 0, 3600 * SEC, 0) == 0;
        if (ok && i % 3 == 0) {
            /* A duplicate keeps the place until it closes too. */
            int d = dup(fd);
            ok = d >= 0;
            close(fd);
            fd = d;
        }
        if (fd >= 0) close(fd);
    }
    fd = ok ? timerfd_create(CLOCK_MONOTONIC, 0) : -1;
    ok = fd >= 0;
    if (fd >= 0) close(fd);
    row("timerfd.release-many", ok);
}

static void nonblock_eagain(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        /* Not set, then set far off: nothing to read. */
        ok = eagain(fd) && arm(fd, 0, 3600 * SEC, 0) == 0 && eagain(fd);
        ok = ok && (fcntl(fd, F_GETFL) & O_NONBLOCK);
        /* The flag belongs to the description: a duplicate shares it. */
        int d = dup(fd);
        ok = ok && d >= 0 && fcntl(d, F_SETFL, 0) == 0 && !(fcntl(fd, F_GETFL) & O_NONBLOCK);
        if (d >= 0) close(d);
        close(fd);
    }
    row("timerfd.nonblock-eagain", ok);
}

static void epoll_with_pipe(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ep = epoll_create1(0), p[2], ok = 0;
    if (fd >= 0 && ep >= 0 && pipe(p) == 0) {
        struct epoll_event ev = {EPOLLIN, {.u32 = 1}}, out[2];
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0;
        ev.data.u32 = 2;
        ok = ok && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
        /* The deadline of the timer ends the wait, which has a limit of 10 s. */
        int64_t t0 = now(CLOCK_MONOTONIC);
        ok = ok && arm(fd, 0, 30 * MS, 0) == 0;
        int n = epoll_wait(ep, out, 2, 10000);
        int64_t waited = now(CLOCK_MONOTONIC) - t0;
        ok = ok && n == 1 && out[0].data.u32 == 2 && (out[0].events & EPOLLIN) && waited < 5 * SEC;
        ok = ok && take(fd) == 1;
        /* The pipe alone is ready after the read; then both, the timer by level. */
        ok = ok && epoll_wait(ep, out, 2, 0) == 0 && write(p[1], "x", 1) == 1;
        n = epoll_wait(ep, out, 2, 0);
        ok = ok && n == 1 && out[0].data.u32 == 1;
        ok = ok && arm(fd, 0, 1 * MS, 1 * MS) == 0 && readable(fd, 5000);
        n = epoll_wait(ep, out, 2, 0);
        ok = ok && n == 2 && epoll_wait(ep, out, 2, 0) == 2;
        close(p[0]);
        close(p[1]);
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    row("timerfd.epoll-with-pipe", ok);
}

static volatile sig_atomic_t hit;
static void on_signal(int sig) {
    (void)sig;
    hit = 1;
}

/* A blocking read in a child that a signal reaches: the parent signals every 5 ms until the child
 * is out (a signal that comes before the child waits only runs its handler). With `restart` the
 * handler is SA_RESTART and the read goes on to its deadline, otherwise the read ends with
 * EINTR. */
static int signalled_read(int restart) {
    int ready[2], ok = 0;
    if (pipe(ready) != 0) return 0;
    pid_t pid = fork();
    if (pid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_signal;
        sa.sa_flags = restart ? SA_RESTART : 0;
        sigemptyset(&sa.sa_mask);
        int fd = timerfd_create(CLOCK_MONOTONIC, 0);
        if (fd < 0 || sigaction(SIGUSR1, &sa, NULL) != 0) _exit(2);
        alarm(60);
        char c = 'r';
        if (write(ready[1], &c, 1) != 1) _exit(3);
        /* Far off for the EINTR case, 300 ms for the restart case. */
        if (arm(fd, 0, restart ? 300 * MS : 3600 * SEC, 0) != 0) _exit(4);
        uint64_t n = take(fd);
        if (restart) _exit(n == 1 && hit ? 0 : 1);
        _exit(n == NONE && errno == EINTR && hit ? 0 : 1);
    }
    if (pid > 0) {
        char c;
        int status = 0, done = 0;
        if (read(ready[0], &c, 1) == 1) {
            struct timespec t = span(5 * MS);
            for (int i = 0; i < 2000 && !done; i++) {
                kill(pid, SIGUSR1);
                nanosleep(&t, NULL);
                done = waitpid(pid, &status, WNOHANG) == pid;
            }
        }
        if (!done) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
        }
        ok = done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    close(ready[0]);
    close(ready[1]);
    return ok;
}

static void eintr(void) { row("timerfd.eintr", signalled_read(0)); }
static void restart(void) { row("timerfd.restart", signalled_read(1)); }

struct waiter {
    int fd;
    int mode; /* 0 read, 1 poll, 2 epoll_wait */
    int done_pipe;
    uint64_t got;
};

static pthread_mutex_t waiting_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int waiting;

static void *waiter_main(void *arg) {
    struct waiter *w = arg;
    int ep = -1;
    if (w->mode == 2) {
        struct epoll_event ev = {EPOLLIN, {.fd = w->fd}};
        ep = epoll_create1(0);
        if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, w->fd, &ev) != 0) return NULL;
    }
    /* The flag goes up just before the wait; the timer is set far off. */
    pthread_mutex_lock(&waiting_lock);
    waiting = 1;
    pthread_mutex_unlock(&waiting_lock);
    if (w->mode == 1) {
        struct pollfd p = {w->fd, POLLIN, 0};
        w->got = poll(&p, 1, -1) == 1 && (p.revents & POLLIN) ? 1 : 0;
    } else if (w->mode == 2) {
        struct epoll_event out[1];
        w->got = epoll_wait(ep, out, 1, -1) == 1 ? 1 : 0;
    } else {
        w->got = take(w->fd);
    }
    if (ep >= 0) close(ep);
    char b = 'd';
    if (write(w->done_pipe, &b, 1) != 1) return NULL;
    return NULL;
}

/* A set by the main thread wakes a thread that waits on the timer. The timer is armed for 60 s
 * before the thread starts, so a thread that is not woken sleeps for 60 s, and the wait of the
 * main thread for the result is bounded by 2 s. The thread says it is about to wait; a pause of
 * 300 ms gives it time to be in the wait (the row holds if it is not yet: it then finds the new
 * setting at its first look, and the break shows in the other trials). */
static int other_thread(int mode) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0), done[2], ok = 0;
    if (fd < 0 || pipe(done) != 0) return 0;
    struct waiter w = {fd, mode, done[1], 0};
    pthread_t t;
    pthread_mutex_lock(&waiting_lock);
    waiting = 0;
    pthread_mutex_unlock(&waiting_lock);
    if (arm(fd, 0, 60 * SEC, 0) == 0 && pthread_create(&t, NULL, waiter_main, &w) == 0) {
        int up = 0;
        for (int i = 0; i < 10000 && !up; i++) {
            pthread_mutex_lock(&waiting_lock);
            up = waiting;
            pthread_mutex_unlock(&waiting_lock);
            if (!up) {
                struct timespec t1 = span(1 * MS);
                nanosleep(&t1, NULL);
            }
        }
        if (up) {
            struct timespec pause = span(300 * MS);
            nanosleep(&pause, NULL);
            ok = arm(fd, 0, 100 * MS, 0) == 0 && readable(done[0], 2000) && w.got == 1;
        }
        /* A thread that was not woken goes on with one more set. */
        if (!ok) arm(fd, 0, 1 * MS, 0);
        pthread_join(t, NULL);
    }
    close(fd);
    close(done[0]);
    close(done[1]);
    return ok;
}

static void settime_other_thread_wakes(void) {
    int ok = 1;
    for (int trial = 0; trial < 3; trial++)
        for (int mode = 0; mode < 3; mode++) ok = other_thread(mode) && ok;
    row("timerfd.settime-other-thread-wakes", ok);
}

/* The child of exec-kept: the descriptors named by argv[3] to argv[6] hold the timers the parent
 * set: a one-shot that expired, one far off with a period, and one with a short period. */
int fdx_timerfd_exec_child(char **argv) {
    int spent = atoi(argv[3]), far = atoi(argv[4]), fast = atoi(argv[5]);
    /* The expired timer still counts its expiration once, and it is non-blocking. */
    if (!readable(spent, 5000) || take(spent) != 1 || !eagain(spent)) return 1;
    struct itimerspec cur;
    if (timerfd_gettime(far, &cur) != 0 || cur.it_interval.tv_sec != 7 || cur.it_interval.tv_nsec != 0 ||
        cur.it_value.tv_sec <= 0 || cur.it_value.tv_sec > 3600)
        return 2;
    struct timespec stall = span(60 * MS);
    nanosleep(&stall, NULL);
    /* The period goes on: the deadlines passed are counted by the new image. */
    uint64_t c = take(fast);
    if (c == NONE || c < 11) return 3;
    return 0;
}

static void exec_kept(void) {
    int spent = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    int far = timerfd_create(CLOCK_MONOTONIC, 0);
    int fast = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (spent >= 0 && far >= 0 && fast >= 0 && arm(spent, 0, 1 * MS, 0) == 0 &&
        arm(far, 0, 3600 * SEC, 7 * SEC) == 0 && arm(fast, 0, 5 * MS, 5 * MS) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            char a[16], b[16], c[16], *args[7], *env[] = {NULL};
            snprintf(a, sizeof a, "%d", spent);
            snprintf(b, sizeof b, "%d", far);
            snprintf(c, sizeof c, "%d", fast);
            args[0] = (char *)"posix-fdx";
            args[1] = (char *)"exec-timerfd";
            args[2] = (char *)"x";
            args[3] = a;
            args[4] = b;
            args[5] = c;
            args[6] = NULL;
            execve(fdx_self, args, env);
            _exit(9);
        }
        if (pid > 0) {
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
    }
    if (spent >= 0) close(spent);
    if (far >= 0) close(far);
    if (fast >= 0) close(fast);
    row("timerfd.exec-kept", ok);
}

/* Departure: a child of fork has a copy of the timer in the guest; in Linux it is the same timer.
 * The row says whether the child's set stayed with the child. */
static void fork_copy(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK), ok = 0;
    if (fd >= 0 && arm(fd, 0, 3600 * SEC, 0) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            struct itimerspec cur;
            /* The child has the setting, and disarms its own timer. */
            int sees = timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_sec > 0;
            _exit(sees && arm(fd, 0, 0, 0) == 0 ? 0 : 1);
        }
        if (pid > 0) {
            int status = 0;
            struct itimerspec cur;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
            /* The parent's timer is still armed: the child's set did not reach it. */
            ok = ok && timerfd_gettime(fd, &cur) == 0 && cur.it_value.tv_sec > 0;
        }
    }
    if (fd >= 0) close(fd);
    row("timerfd.fork-copy", ok);
}

/* Departure: the guest does not follow a step of the calendar. */
static void cancel_on_set_einval(void) {
    int fd = timerfd_create(CLOCK_REALTIME, 0), ok = 0;
    if (fd >= 0) {
        struct itimerspec s = {{0, 0}, span(now(CLOCK_REALTIME) + 3600 * SEC)};
        ok = timerfd_settime(fd, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &s, NULL) == -1 &&
             errno == EINVAL;
        close(fd);
    }
    row("timerfd.cancel-on-set-einval", ok);
}

/* Departure: a system that sleeps can be woken by an alarm clock in Linux; the guest has none. */
static void alarm_clock_einval(void) {
    int ok = 1;
    int clocks[2] = {CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM};
    for (int i = 0; i < 2; i++) {
        int fd = timerfd_create(clocks[i], 0);
        if (fd >= 0) {
            close(fd);
            ok = 0;
        } else if (errno != EINVAL) {
            ok = 0;
        }
    }
    row("timerfd.alarm-clock-einval", ok);
}

/* Departure: a timerfd is not passed in SCM_RIGHTS in the guest. */
static void scm_eopnotsupp(void) {
    int sv[2], fd = timerfd_create(CLOCK_MONOTONIC, 0), ok = 0;
    if (fd >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } u;
        char b = 't';
        struct iovec iov = {&b, 1};
        struct msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = u.buf;
        m.msg_controllen = sizeof u.buf;
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &fd, sizeof fd);
        ok = sendmsg(sv[0], &m, 0) == -1 && errno == EOPNOTSUPP;
        close(sv[0]);
        close(sv[1]);
    }
    if (fd >= 0) close(fd);
    row("timerfd.scm-eopnotsupp", ok);
}

/* A measurement, printed and not judged (the line has no row name): the greatest lateness of the
 * wake-up of a blocking read of a timerfd against clock_nanosleep on the same absolute deadline. */
static void latency(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (fd < 0) return;
    int64_t worst_fd = 0, worst_sleep = 0;
    for (int i = 0; i < 100; i++) {
        int64_t at = now(CLOCK_MONOTONIC) + 2 * MS;
        if (arm(fd, TFD_TIMER_ABSTIME, at, 0) != 0 || take(fd) != 1) break;
        int64_t late = now(CLOCK_MONOTONIC) - at;
        if (late > worst_fd) worst_fd = late;
        at = now(CLOCK_MONOTONIC) + 2 * MS;
        struct timespec t = span(at);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL);
        late = now(CLOCK_MONOTONIC) - at;
        if (late > worst_sleep) worst_sleep = late;
    }
    close(fd);
    printf("measure timerfd.latency: the greatest lateness of a wake-up, timerfd %lld ns, clock_nanosleep %lld ns\n",
           (long long)worst_fd, (long long)worst_sleep);
    fflush(stdout);
}

void fdx_timerfd(void) {
    oneshot();
    periodic_count();
    settime_resets();
    disarm();
    abstime_monotonic();
    abstime_realtime();
    gettime_relative();
    short_buffer();
    errors();
    nonblock_eagain();
    epoll_with_pipe();
    epollet_periodic();
    release_many();
    settime_other_thread_wakes();
    eintr();
    restart();
    exec_kept();
    fork_copy();
    cancel_on_set_einval();
    alarm_clock_einval();
    scm_eopnotsupp();
    latency();
}
