/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* signalfd: signals read through a descriptor (signalfd(2)). The program blocks a signal in every
 * thread before it reads it; the descriptor reads the signals of the reading thread and of its
 * process. The rows judge outcomes, and no fixed sleep decides one (a sleep only gives a thread
 * time to block or a signal time to arrive). */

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
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef FDX_GUEST
/* The probe of the layer: the next poll of this thread stands 300 ms after its last look, before
 * it sleeps. */
void stafeto_probe_window(int site);
int stafeto_probe_window_reached(void);
#define SIGNALFD_WINDOW 6
#endif

#define MS 1000000LL
#define SEC 1000000000LL

static sigset_t held;

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static sigset_t set_of(int a, int b) {
    sigset_t s;
    sigemptyset(&s);
    if (a) sigaddset(&s, a);
    if (b) sigaddset(&s, b);
    return s;
}

/* A signalfd for one or two signals, non-blocking unless `flags` says otherwise. */
static int make(int a, int b, int flags) {
    sigset_t s = set_of(a, b);
    return signalfd(-1, &s, flags);
}

/* One record read from `fd`: 1 when a whole record came, 0 with errno set when not. */
static int take(int fd, struct signalfd_siginfo *si) {
    memset(si, 0xa5, sizeof *si);
    return read(fd, si, sizeof *si) == (ssize_t)sizeof *si;
}

static int eagain(int fd) {
    struct signalfd_siginfo si;
    return !take(fd, &si) && errno == EAGAIN;
}

static int readable(int fd, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

/* Takes what is pending of the signals the part uses, so that no row leaves one for the next. */
static void drain(void) {
    siginfo_t info;
    struct timespec zero = {0, 0};
    while (sigtimedwait(&held, &info, &zero) > 0) {
    }
}

static void *quiet(void *arg) {
    volatile int *stop = arg;
    while (!*stop) pause_ms(2);
    return NULL;
}

static void sigterm_kill(void) {
    volatile int stop = 0;
    pthread_t t;
    int fd = make(SIGTERM, 0, SFD_NONBLOCK), ok = 0;
    /* Both threads block SIGTERM (the second inherits the mask), or the default action would
     * end the process. */
    if (fd >= 0 && pthread_create(&t, NULL, quiet, (void *)&stop) == 0) {
        struct signalfd_siginfo si;
        ok = eagain(fd) && kill(getpid(), SIGTERM) == 0 && readable(fd, 5000) && take(fd, &si);
        ok = ok && si.ssi_signo == SIGTERM && si.ssi_pid == (uint32_t)getpid() &&
             si.ssi_uid == (uint32_t)getuid() && si.ssi_code == SI_USER && eagain(fd);
        stop = 1;
        pthread_join(t, NULL);
    }
    if (fd >= 0) close(fd);
    drain();
    row("signalfd.sigterm-kill", ok);
}

static void sigchld_default(void) {
    sigset_t one = set_of(SIGCHLD, 0), before;
    struct sigaction dfl, old;
    memset(&dfl, 0, sizeof dfl);
    dfl.sa_handler = SIG_DFL;
    sigaction(SIGCHLD, &dfl, &old);
    pthread_sigmask(SIG_BLOCK, &one, &before);
    int fd = signalfd(-1, &one, 0), ok = 0;
    if (fd >= 0) {
        pid_t pid = fork();
        if (pid == 0) _exit(7);
        if (pid > 0) {
            struct signalfd_siginfo si;
            /* SIGCHLD is ignored by default and blocked: it waits, and the descriptor reads it
             * with the status of the child. */
            ok = readable(fd, 10000) && take(fd, &si) && si.ssi_signo == SIGCHLD &&
                 si.ssi_pid == (uint32_t)pid && si.ssi_code == CLD_EXITED && si.ssi_status == 7;
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && ok;
        }
        close(fd);
    }
    pthread_sigmask(SIG_SETMASK, &before, NULL);
    sigaction(SIGCHLD, &old, NULL);
    drain();
    row("signalfd.sigchld-default", ok);
}

static void thread_directed_own(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        struct signalfd_siginfo si;
        ok = pthread_kill(pthread_self(), SIGUSR1) == 0 && readable(fd, 5000) && take(fd, &si);
        ok = ok && si.ssi_signo == SIGUSR1 && si.ssi_pid == (uint32_t)getpid() && eagain(fd);
        close(fd);
    }
    drain();
    row("signalfd.thread-directed-own", ok);
}

struct other {
    int fd;
    volatile int pending;
    volatile int done;
    int got;
};

static void *other_thread(void *arg) {
    struct other *o = arg;
    sigset_t p;
    /* Waits until the signal sent to this thread is pending for it. */
    for (int i = 0; i < 5000; i++) {
        sigpending(&p);
        if (sigismember(&p, SIGUSR1)) break;
        pause_ms(2);
    }
    o->pending = 1;
    while (!o->done) pause_ms(2);
    struct signalfd_siginfo si;
    o->got = take(o->fd, &si) && si.ssi_signo == SIGUSR1;
    return NULL;
}

static void thread_directed_other_not_seen(void) {
    struct other o = {make(SIGUSR1, 0, SFD_NONBLOCK), 0, 0, 0};
    pthread_t t;
    int ok = 0;
    if (o.fd >= 0 && pthread_create(&t, NULL, other_thread, &o) == 0) {
        ok = pthread_kill(t, SIGUSR1) == 0;
        for (int i = 0; i < 5000 && !o.pending; i++) pause_ms(2);
        /* The signal is the other thread's: this thread sees nothing, and the other reads it. */
        ok = ok && o.pending && eagain(o.fd) && !readable(o.fd, 0);
        o.done = 1;
        pthread_join(t, NULL);
        ok = ok && o.got;
    }
    if (o.fd >= 0) close(o.fd);
    drain();
    row("signalfd.thread-directed-other-not-seen", ok);
}

static void rt_queue_order(void) {
    int r0 = SIGRTMIN, r1 = SIGRTMIN + 1;
    sigset_t add = set_of(r0, r1);
    pthread_sigmask(SIG_BLOCK, &add, NULL);
    int fd = make(r0, r1, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        union sigval v;
        pid_t me = getpid();
        v.sival_int = 11;
        ok = sigqueue(me, r1, v) == 0;
        v.sival_int = 22;
        ok = ok && sigqueue(me, r0, v) == 0;
        v.sival_int = 33;
        ok = ok && sigqueue(me, r0, v) == 0;
        struct signalfd_siginfo si[4];
        memset(si, 0, sizeof si);
        /* Room for four: three come, the lower number first and the occurrences of one number
         * in the order they were sent, each with its value. */
        ssize_t n = ok ? read(fd, si, sizeof si) : -1;
        ok = ok && n == (ssize_t)(3 * sizeof si[0]) && si[0].ssi_signo == (uint32_t)r0 &&
             si[0].ssi_int == 22 && si[0].ssi_code == SI_QUEUE && si[1].ssi_signo == (uint32_t)r0 &&
             si[1].ssi_int == 33 && si[2].ssi_signo == (uint32_t)r1 && si[2].ssi_int == 11 &&
             si[2].ssi_pid == (uint32_t)me && si[2].ssi_ptr == 11 && eagain(fd);
        close(fd);
    }
    sigset_t one = set_of(r0, r1);
    siginfo_t info;
    struct timespec zero = {0, 0};
    while (sigtimedwait(&one, &info, &zero) > 0) {
    }
    pthread_sigmask(SIG_UNBLOCK, &add, NULL);
    row("signalfd.rt-queue-order", ok);
}

static void replace_mask(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        struct signalfd_siginfo si;
        sigset_t two = set_of(SIGUSR2, 0);
        /* A signal outside the set waits and is not read. */
        ok = kill(getpid(), SIGUSR2) == 0 && eagain(fd) && !readable(fd, 0);
        ok = ok && signalfd(fd, &two, 0) == fd && readable(fd, 5000) && take(fd, &si) &&
             si.ssi_signo == SIGUSR2;
        /* The old signal is outside the set now. */
        ok = ok && kill(getpid(), SIGUSR1) == 0 && eagain(fd);
        close(fd);
    }
    drain();
    row("signalfd.replace-mask", ok);
}

static void sigkill_ignored(void) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGKILL);
    sigaddset(&s, SIGSTOP);
    int only = signalfd(-1, &s, SFD_NONBLOCK), ok = only >= 0 && eagain(only);
    sigaddset(&s, SIGUSR1);
    int fd = signalfd(-1, &s, SFD_NONBLOCK);
    if (fd >= 0) {
        struct signalfd_siginfo si;
        ok = ok && kill(getpid(), SIGUSR1) == 0 && readable(fd, 5000) && take(fd, &si) &&
             si.ssi_signo == SIGUSR1;
        close(fd);
    } else {
        ok = 0;
    }
    if (only >= 0) close(only);
    drain();
    row("signalfd.sigkill-ignored", ok);
}

static volatile sig_atomic_t ran_usr1, ran_usr2;
static void on_usr1(int sig) {
    (void)sig;
    ran_usr1++;
}
static void on_usr2(int sig) {
    (void)sig;
    ran_usr2++;
}

/* A signal the thread blocks is read and no handler runs for it; one it lets through goes to its
 * handler and is not readable. */
static void blocked_not_delivered(void) {
    struct sigaction act, old1, old2;
    memset(&act, 0, sizeof act);
    sigemptyset(&act.sa_mask);
    act.sa_handler = on_usr1;
    sigaction(SIGUSR1, &act, &old1);
    act.sa_handler = on_usr2;
    sigaction(SIGUSR2, &act, &old2);
    ran_usr1 = ran_usr2 = 0;
    int fd = make(SIGUSR1, SIGUSR2, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        sigset_t one = set_of(SIGUSR2, 0);
        struct signalfd_siginfo si[2];
        /* SIGUSR1 stays blocked (the part blocks it), SIGUSR2 is let through. */
        pthread_sigmask(SIG_UNBLOCK, &one, NULL);
        ok = kill(getpid(), SIGUSR1) == 0 && kill(getpid(), SIGUSR2) == 0;
        pthread_sigmask(SIG_BLOCK, &one, NULL);
        ssize_t n = ok ? read(fd, si, sizeof si) : -1;
        ok = ok && n == (ssize_t)sizeof si[0] && si[0].ssi_signo == SIGUSR1 && ran_usr1 == 0 &&
             ran_usr2 == 1 && eagain(fd);
        close(fd);
    }
    sigaction(SIGUSR1, &old1, NULL);
    sigaction(SIGUSR2, &old2, NULL);
    drain();
    row("signalfd.blocked-not-delivered", ok);
}

static void short_buffer_einval(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        char buf[sizeof(struct signalfd_siginfo)];
        struct signalfd_siginfo si;
        ok = kill(getpid(), SIGUSR1) == 0 && readable(fd, 5000);
        /* A buffer under one record is EINVAL, with or without a signal waiting, and it takes
         * nothing. */
        ok = ok && read(fd, buf, sizeof buf - 1) == -1 && errno == EINVAL;
        ok = ok && read(fd, buf, 0) == -1 && errno == EINVAL;
        ok = ok && take(fd, &si) && si.ssi_signo == SIGUSR1;
        ok = ok && read(fd, buf, sizeof buf - 1) == -1 && errno == EINVAL;
        close(fd);
    }
    drain();
    row("signalfd.short-buffer-einval", ok);
}

static void nonblock_eagain(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        ok = eagain(fd) && (fcntl(fd, F_GETFL) & O_NONBLOCK);
        ok = ok && fcntl(fd, F_SETFL, 0) == 0 && !(fcntl(fd, F_GETFL) & O_NONBLOCK);
        close(fd);
    }
    row("signalfd.nonblock-eagain", ok);
}

struct sender {
    volatile int armed;
    /* Set by the waiting thread when its wait is over. */
    volatile int done;
    long delay_ms;
    int signal;
    /* A signal sent to this thread (the one that waits) or to the process. */
    int directed;
    pthread_t target;
};

static void send_signal(struct sender *s) {
    if (s->directed)
        pthread_kill(s->target, s->signal);
    else
        kill(getpid(), s->signal);
}

/* Sends the signal: after the delay, or (in the guest, with `armed`) once the poll of the main
 * thread stands in the window after its last look. A wait that lost the wake-up sleeps on, so a
 * second signal, sent to the waiting thread, ends it after 1.5 s, and the row sees the delay. */
static void *send_later(void *arg) {
    struct sender *s = arg;
#ifdef FDX_GUEST
    if (s->armed) {
        for (int i = 0; i < 5000 && !stafeto_probe_window_reached(); i++) pause_ms(1);
    } else
#endif
        pause_ms(s->delay_ms);
    send_signal(s);
    for (int i = 0; i < 150 && !s->done; i++) pause_ms(10);
    if (!s->done) pthread_kill(s->target, SIGUSR2);
    return NULL;
}

static int64_t elapsed_ms(const struct timespec *a, const struct timespec *b) {
    return ((int64_t)(b->tv_sec - a->tv_sec) * SEC + (b->tv_nsec - a->tv_nsec)) / MS;
}

/* A poll of `fd` (which reads SIGUSR1 and SIGUSR2), or an epoll wait on `ep` when it is not -1,
 * with a timeout of 5 s, started before a signal sent by another thread: it must end within 1 s of
 * the signal, so a timeout that ends a wait whose wake-up was lost does not pass the row (the
 * first timed wait made a turn of its own once, which it did, #884). */
static int wait_then_send(int fd, int ep, int armed, int directed) {
    struct sender s = {armed, 0, 100, SIGUSR1, directed, pthread_self()};
    pthread_t t;
    if (pthread_create(&t, NULL, send_later, &s) != 0) return 0;
#ifdef FDX_GUEST
    if (armed) stafeto_probe_window(SIGNALFD_WINDOW);
#endif
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    struct epoll_event out[1];
    int ok = ep >= 0 ? epoll_wait(ep, out, 1, 5000) == 1 && (out[0].events & EPOLLIN)
                     : readable(fd, 5000);
    clock_gettime(CLOCK_MONOTONIC, &b);
    s.done = 1;
    pthread_join(t, NULL);
    ok = ok && elapsed_ms(&a, &b) < 1000;
    struct signalfd_siginfo si;
    int first = 0;
    /* Whatever the sender left is taken, so that the next trial starts clean. */
    while (take(fd, &si)) {
        if (!first) ok = ok && si.ssi_signo == SIGUSR1;
        first = 1;
    }
    return ok && first;
}

static void poll_ready(void) {
    int fd = make(SIGUSR1, SIGUSR2, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        struct signalfd_siginfo si;
        ok = !readable(fd, 0) && kill(getpid(), SIGUSR1) == 0 && readable(fd, 5000);
        ok = ok && take(fd, &si) && !readable(fd, 0);
        /* A signal that arrives while the poll sleeps wakes it. */
        ok = ok && wait_then_send(fd, -1, 0, 0) && wait_then_send(fd, -1, 0, 1);
        /* And one that arrives after the last look of the poll, before it sleeps: sent to the
         * thread that polls, or to the process. */
        for (int trial = 0; trial < 4; trial++) ok = ok && wait_then_send(fd, -1, 1, trial % 2);
        close(fd);
    }
    drain();
    row("signalfd.poll-ready", ok);
}

static void epoll_ready(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ep = epoll_create1(0), ok = 0;
    if (fd >= 0 && ep >= 0) {
        struct epoll_event ev = {EPOLLIN, {.u32 = 7}}, out[2];
        struct signalfd_siginfo si;
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0 && epoll_wait(ep, out, 2, 0) == 0;
        /* A signal sent while the wait sleeps comes through it, and the signalfd has it. */
        struct sender s = {0, 0, 100, SIGUSR1, 0, pthread_self()};
        pthread_t t;
        if (ok && pthread_create(&t, NULL, send_later, &s) == 0) {
            int n = epoll_wait(ep, out, 2, 5000);
            s.done = 1;
            pthread_join(t, NULL);
            ok = n == 1 && out[0].data.u32 == 7 && (out[0].events & EPOLLIN) && take(fd, &si) &&
                 si.ssi_signo == SIGUSR1;
        } else {
            ok = 0;
        }
        /* One that was there before the wait is reported by level until it is read. */
        ok = ok && kill(getpid(), SIGUSR1) == 0 && epoll_wait(ep, out, 2, 5000) == 1 &&
             epoll_wait(ep, out, 2, 0) == 1 && take(fd, &si) && epoll_wait(ep, out, 2, 0) == 0;
        /* And one that arrives after the last look of the wait, before it sleeps (the guest
         * holds the wait there): to the waiting thread or to the process. */
        sigset_t both = set_of(SIGUSR1, SIGUSR2);
        ok = ok && signalfd(fd, &both, 0) == fd;
        for (int trial = 0; ok && trial < 4; trial++) ok = wait_then_send(fd, ep, 1, trial % 2);
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    drain();
    row("signalfd.epoll-ready", ok);
}

static void fork_child_own(void) {
    int fd = make(SIGUSR1, 0, 0), up[2], ok = 0;
    if (fd >= 0 && pipe(up) == 0) {
        /* A signal pending in the parent at the fork is not the child's. */
        ok = kill(getpid(), SIGUSR1) == 0;
        pid_t pid = ok ? fork() : -1;
        if (pid == 0) {
            struct signalfd_siginfo si;
            int fl = fcntl(fd, F_GETFL);
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            int mine = eagain(fd);
            fcntl(fd, F_SETFL, fl);
            if (write(up[1], mine ? "y" : "n", 1) != 1) _exit(4);
            /* Then the signal sent to the child comes through the descriptor it inherited. */
            _exit(mine && take(fd, &si) && si.ssi_signo == SIGUSR1 && si.ssi_pid != (uint32_t)getpid() ? 0 : 3);
        }
        if (pid > 0) {
            char c = 0;
            int status = 0;
            ok = read(up[0], &c, 1) == 1 && c == 'y' && kill(pid, SIGUSR1) == 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 && ok;
            /* The parent's own signal is still its own. */
            struct signalfd_siginfo si;
            fcntl(fd, F_SETFL, O_NONBLOCK);
            ok = ok && take(fd, &si) && si.ssi_signo == SIGUSR1 && si.ssi_pid == (uint32_t)getpid();
        } else {
            ok = 0;
        }
        close(up[0]);
        close(up[1]);
    }
    if (fd >= 0) close(fd);
    drain();
    row("signalfd.fork-child-own", ok);
}

int fdx_signalfd_exec_child(char **argv) {
    int fd = atoi(argv[3]);
    struct signalfd_siginfo si;
    /* The signal that was pending at the exec is there, and the set came across. */
    if (!take(fd, &si) || si.ssi_signo != SIGUSR1) return 1;
    if (kill(getpid(), SIGUSR1) != 0 || !readable(fd, 5000) || !take(fd, &si) || si.ssi_signo != SIGUSR1)
        return 2;
    if (kill(getpid(), SIGUSR2) != 0 || !eagain(fd)) return 3;
    if ((fcntl(fd, F_GETFL) & O_NONBLOCK) == 0) return 4;
    return 0;
}

static void exec_carries(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        pid_t pid = fork();
        if (pid == 0) {
            char a[16], *args[5], *env[] = {NULL};
            snprintf(a, sizeof a, "%d", fd);
            args[0] = (char *)"posix-fdx";
            args[1] = (char *)"exec-signalfd";
            args[2] = (char *)"x";
            args[3] = a;
            args[4] = NULL;
            /* A signal pending at the exec stays available to the new image. */
            if (kill(getpid(), SIGUSR1) != 0) _exit(8);
            execve(fdx_self, args, env);
            _exit(9);
        }
        if (pid > 0) {
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        close(fd);
    }
    drain();
    row("signalfd.exec-carries", ok);
}

static void blocking_read(void) {
    int fd = make(SIGUSR1, 0, 0), ok = 0;
    if (fd >= 0) {
        struct sender s = {0, 0, 100, SIGUSR1, 0, pthread_self()};
        struct signalfd_siginfo si;
        pthread_t t;
        if (pthread_create(&t, NULL, send_later, &s) == 0) {
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            ok = take(fd, &si) && si.ssi_signo == SIGUSR1;
            clock_gettime(CLOCK_MONOTONIC, &b);
            s.done = 1;
            pthread_join(t, NULL);
            /* The read waited for the signal, which the sender gave after 100 ms. */
            ok = ok && ((int64_t)(b.tv_sec - a.tv_sec) * SEC + (b.tv_nsec - a.tv_nsec)) >= 50 * MS;
        }
        close(fd);
    }
    drain();
    row("signalfd.blocking-read", ok);
}

/* A child of a fork makes its own epoll set, adds the signalfd it inherited and waits: the signal
 * sent to the child is its own, and the set reports it. (The epoll set of the parent is of no use
 * to the child in the guest, and on Linux the readiness of a signalfd in it goes to the parent's
 * process alone; the child's own set works on both.) */
static void child_epoll_own(void) {
    int fd = make(SIGUSR1, 0, SFD_NONBLOCK), up[2], ok = 0;
    if (fd >= 0 && pipe(up) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            struct epoll_event ev = {EPOLLIN, {.u32 = 3}}, out[1];
            struct signalfd_siginfo si;
            int ep = epoll_create1(0);
            int good = ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
            char c = 'r';
            if (write(up[1], &c, 1) != 1) _exit(4);
            good = good && epoll_wait(ep, out, 1, 5000) == 1 && out[0].data.u32 == 3 &&
                   take(fd, &si) && si.ssi_signo == SIGUSR1 && si.ssi_pid != (uint32_t)getpid();
            _exit(good ? 0 : 5);
        }
        if (pid > 0) {
            char c = 0;
            int status = 0;
            ok = read(up[0], &c, 1) == 1;
            pause_ms(100);
            ok = ok && kill(pid, SIGUSR1) == 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 && ok;
        }
        close(up[0]);
        close(up[1]);
    }
    if (fd >= 0) close(fd);
    drain();
    row("signalfd.child-epoll-own", ok);
}

#ifndef SI_TKILL
#define SI_TKILL (-6)
#endif

/* A signal one thread sends to a thread says SI_TKILL from the process, for pthread_kill and for
 * raise alike (the code Linux gives for tgkill). */
static void thread_code(void) {
    int fd = make(SIGUSR1, SIGUSR2, SFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        struct signalfd_siginfo si;
        ok = pthread_kill(pthread_self(), SIGUSR1) == 0 && take(fd, &si) && si.ssi_signo == SIGUSR1 &&
             si.ssi_code == SI_TKILL && si.ssi_pid == (uint32_t)getpid();
        ok = ok && raise(SIGUSR2) == 0 && take(fd, &si) && si.ssi_signo == SIGUSR2 &&
             si.ssi_code == SI_TKILL && si.ssi_pid == (uint32_t)getpid();
        close(fd);
    }
    drain();
    row("signalfd.thread-code", ok);
}

static int arm_timer(timer_t *id, int ms, int periodic) {
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = SIGUSR1;
    sev.sigev_value.sival_int = 77;
    struct itimerspec spec;
    memset(&spec, 0, sizeof spec);
    spec.it_value.tv_nsec = ms * 1000000L;
    if (periodic) spec.it_interval.tv_nsec = ms * 1000000L;
    return timer_create(CLOCK_MONOTONIC, &sev, id) == 0 && timer_settime(*id, 0, &spec, NULL) == 0;
}

/* A timer with SIGEV_SIGNAL read through a signalfd: the code SI_TIMER and its value. */
static void timer_signal(void) {
    int fd = make(SIGUSR1, 0, 0), ok = 0;
    timer_t id;
    if (fd >= 0 && arm_timer(&id, 5, 0)) {
        struct signalfd_siginfo si;
        ok = readable(fd, 5000) && take(fd, &si) && si.ssi_signo == SIGUSR1 && si.ssi_code == SI_TIMER &&
             si.ssi_int == 77 && si.ssi_ptr == 77;
        timer_delete(id);
    }
    if (fd >= 0) close(fd);
    drain();
    row("signalfd.timer-signal", ok);
}

/* Departure: the overrun of a timer (the expirations that came while its signal waited) is in the
 * record on Linux; the guest keeps it in the process service and leaves the field 0. */
static void timer_overrun(void) {
    int fd = make(SIGUSR1, 0, 0), ok = 0;
    timer_t id;
    if (fd >= 0 && arm_timer(&id, 2, 1)) {
        struct signalfd_siginfo si;
        pause_ms(60);
        ok = take(fd, &si) && si.ssi_signo == SIGUSR1 && si.ssi_overrun >= 1;
        timer_delete(id);
    }
    if (fd >= 0) close(fd);
    drain();
    row("signalfd.timer-overrun", ok);
}

struct eintr_sender {
    pthread_t target;
    int restart;
};

static void *eintr_send(void *arg) {
    struct eintr_sender *s = arg;
    pause_ms(100);
    pthread_kill(s->target, SIGUSR2);
    if (s->restart) {
        pause_ms(100);
        pthread_kill(s->target, SIGUSR1);
    }
    return NULL;
}

/* A handler for another signal ends a blocking read of a signalfd with EINTR, and the read goes on
 * when the handler is SA_RESTART. */
static void read_eintr(void) {
    int fd = make(SIGUSR1, 0, 0), ok = 1;
    struct sigaction act, old;
    sigset_t two = set_of(SIGUSR2, 0);
    pthread_sigmask(SIG_UNBLOCK, &two, NULL);
    for (int restart = 0; restart < 2 && ok && fd >= 0; restart++) {
        memset(&act, 0, sizeof act);
        sigemptyset(&act.sa_mask);
        act.sa_handler = on_usr2;
        act.sa_flags = restart ? SA_RESTART : 0;
        sigaction(SIGUSR2, &act, &old);
        ran_usr2 = 0;
        struct eintr_sender s = {pthread_self(), restart};
        pthread_t t;
        struct signalfd_siginfo si;
        if (pthread_create(&t, NULL, eintr_send, &s) != 0) {
            ok = 0;
            break;
        }
        ssize_t n = read(fd, &si, sizeof si);
        pthread_join(t, NULL);
        if (restart)
            ok = n == (ssize_t)sizeof si && si.ssi_signo == SIGUSR1 && ran_usr2 == 1;
        else
            ok = n == -1 && errno == EINTR && ran_usr2 == 1;
        sigaction(SIGUSR2, &old, NULL);
    }
    pthread_sigmask(SIG_BLOCK, &two, NULL);
    if (fd >= 0) close(fd); else ok = 0;
    drain();
    row("signalfd.read-eintr", ok);
}

#define ONCE 1000
static int seen[ONCE];
static volatile int stop_once;

static void on_rt(int sig, siginfo_t *info, void *context) {
    (void)sig;
    (void)context;
    int v = info->si_value.sival_int;
    if (v >= 0 && v < ONCE) __atomic_fetch_add(&seen[v], 1, __ATOMIC_SEQ_CST);
}

static void *once_reader(void *arg) {
    int fd = *(int *)arg;
    struct signalfd_siginfo si;
    while (!stop_once) {
        if (readable(fd, 50) && take(fd, &si) && si.ssi_int >= 0 && si.ssi_int < ONCE)
            __atomic_fetch_add(&seen[si.ssi_int], 1, __ATOMIC_SEQ_CST);
    }
    return NULL;
}

static void *once_handler(void *arg) {
    sigset_t s = set_of(SIGRTMIN, 0);
    (void)arg;
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    while (!stop_once) pause_ms(5);
    return NULL;
}

/* 1000 queued real-time signals while one thread reads them through a signalfd and another has
 * them unblocked with a handler: each occurrence reaches exactly one of the two, once. (Run under
 * STAFETO_SMP=4 as well.) */
static void smp_once(void) {
    int rt = SIGRTMIN, ok = 0;
    sigset_t add = set_of(rt, 0);
    pthread_sigmask(SIG_BLOCK, &add, NULL);
    int fd = make(rt, 0, SFD_NONBLOCK);
    struct sigaction act, old;
    memset(&act, 0, sizeof act);
    sigemptyset(&act.sa_mask);
    act.sa_sigaction = on_rt;
    act.sa_flags = SA_SIGINFO;
    sigaction(rt, &act, &old);
    memset(seen, 0, sizeof seen);
    stop_once = 0;
    pthread_t r, h;
    if (fd >= 0 && pthread_create(&r, NULL, once_reader, &fd) == 0) {
        if (pthread_create(&h, NULL, once_handler, NULL) == 0) {
            int sent = 0, spins = 0;
            while (sent < ONCE && spins < 20000) {
                union sigval v;
                v.sival_int = sent;
                if (sigqueue(getpid(), rt, v) == 0) {
                    sent++;
                } else if (errno == EAGAIN) {
                    spins++;
                    pause_ms(1);
                } else {
                    break;
                }
            }
            int total = 0;
            for (int i = 0; i < 6000; i++) {
                total = 0;
                for (int k = 0; k < ONCE; k++) total += __atomic_load_n(&seen[k], __ATOMIC_SEQ_CST);
                if (total >= ONCE) break;
                pause_ms(5);
            }
            pause_ms(100);
            stop_once = 1;
            pthread_join(h, NULL);
            ok = sent == ONCE;
            for (int k = 0; k < ONCE; k++) ok = ok && __atomic_load_n(&seen[k], __ATOMIC_SEQ_CST) == 1;
        } else {
            stop_once = 1;
        }
        pthread_join(r, NULL);
    }
    sigaction(rt, &old, NULL);
    if (fd >= 0) close(fd);
    siginfo_t info;
    struct timespec zero = {0, 0};
    while (sigtimedwait(&add, &info, &zero) > 0) {
    }
    pthread_sigmask(SIG_UNBLOCK, &add, NULL);
    row("signalfd.smp-once", ok);
}

/* Departure: a signalfd lives in the library of the process, so SCM_RIGHTS refuses it. */
static void scm_eopnotsupp(void) {
    int sv[2], fd = make(SIGUSR1, 0, 0), ok = 0;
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
    row("signalfd.scm-eopnotsupp", ok);
}

void fdx_signalfd(void) {
    sigset_t before;
    held = set_of(SIGUSR1, SIGUSR2);
    sigaddset(&held, SIGTERM);
    sigaddset(&held, SIGCHLD);
    sigaddset(&held, SIGRTMIN);
    sigaddset(&held, SIGRTMIN + 1);
    /* Every thread of the part blocks what the part reads. */
    pthread_sigmask(SIG_BLOCK, &held, &before);
    drain();
    sigterm_kill();
    sigchld_default();
    thread_directed_own();
    thread_directed_other_not_seen();
    rt_queue_order();
    replace_mask();
    sigkill_ignored();
    blocked_not_delivered();
    short_buffer_einval();
    nonblock_eagain();
    poll_ready();
    epoll_ready();
    fork_child_own();
    exec_carries();
    blocking_read();
    thread_code();
    timer_signal();
    timer_overrun();
    read_eintr();
    smp_once();
    child_epoll_own();
    scm_eopnotsupp();
    pthread_sigmask(SIG_SETMASK, &before, NULL);
}
