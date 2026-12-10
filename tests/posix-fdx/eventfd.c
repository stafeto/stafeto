/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* eventfd: a counter of 64 bits behind a descriptor (eventfd(2)). */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FULL 0xfffffffffffffffeULL

static int put(int fd, uint64_t v) { return write(fd, &v, sizeof v) == (ssize_t)sizeof v; }

/* The value read, or (uint64_t)-1 with errno set by the failed read. */
static uint64_t get(int fd) {
    uint64_t v;
    return read(fd, &v, sizeof v) == (ssize_t)sizeof v ? v : (uint64_t)-1;
}

static void read_resets(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        ok = put(fd, 3) && put(fd, 4) && get(fd) == 7;
        /* Reset: the next read finds nothing. */
        ok = ok && get(fd) == (uint64_t)-1 && errno == EAGAIN;
        /* The initial value is the first count. */
        int g = eventfd(5, EFD_NONBLOCK);
        ok = ok && g >= 0 && get(g) == 5;
        if (g >= 0) close(g);
        close(fd);
    }
    row("eventfd.read-resets", ok);
}

static void semaphore(void) {
    int fd = eventfd(3, EFD_NONBLOCK | EFD_SEMAPHORE), ok = 0;
    if (fd >= 0) {
        ok = get(fd) == 1 && get(fd) == 1 && get(fd) == 1;
        ok = ok && get(fd) == (uint64_t)-1 && errno == EAGAIN;
        close(fd);
    }
    row("eventfd.semaphore", ok);
}

static void short_buffer(void) {
    int fd = eventfd(1, EFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        char small[7] = {1};
        ok = read(fd, small, sizeof small) == -1 && errno == EINVAL;
        ok = ok && write(fd, small, sizeof small) == -1 && errno == EINVAL;
        close(fd);
    }
    row("eventfd.short-buffer-einval", ok);
}

static void max_einval(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        uint64_t v = UINT64_MAX;
        ok = write(fd, &v, sizeof v) == -1 && errno == EINVAL;
        close(fd);
    }
    row("eventfd.max-einval", ok);
}

static void overflow(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        ok = put(fd, FULL);
        uint64_t one = 1;
        ok = ok && write(fd, &one, sizeof one) == -1 && errno == EAGAIN;
        /* A read makes room again. */
        ok = ok && get(fd) == FULL && put(fd, 1);
        close(fd);
    }
    row("eventfd.overflow-eagain", ok);
}

static short events(int fd, short want) {
    struct pollfd p = {fd, want, 0};
    return poll(&p, 1, 0) == 1 ? p.revents : 0;
}

static void poll_in_out(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ok = 0;
    if (fd >= 0) {
        short empty = events(fd, POLLIN | POLLOUT);
        put(fd, 1);
        short some = events(fd, POLLIN | POLLOUT);
        get(fd);
        put(fd, FULL);
        short full = events(fd, POLLIN | POLLOUT);
        ok = empty == POLLOUT && some == (POLLIN | POLLOUT) && full == POLLIN;
        close(fd);
    }
    row("eventfd.poll-in-out", ok);
}

static int ready_count(int ep) {
    struct epoll_event out[2];
    return epoll_wait(ep, out, 2, 0);
}

static void epoll_level(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ep = epoll_create1(0), ok = 0;
    if (fd >= 0 && ep >= 0) {
        struct epoll_event ev = {EPOLLIN, {.fd = fd}};
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0 && ready_count(ep) == 0;
        put(fd, 1);
        /* Level: ready again and again until the counter is read. */
        ok = ok && ready_count(ep) == 1 && ready_count(ep) == 1;
        get(fd);
        ok = ok && ready_count(ep) == 0;
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    row("eventfd.epoll-level", ok);
}

/* Linux reports an edge for every write, also while the counter has a value (the waker of mio). */
static void epollet_rewrite(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ep = epoll_create1(0), ok = 0;
    if (fd >= 0 && ep >= 0) {
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = fd}};
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
        put(fd, 1);
        ok = ok && ready_count(ep) == 1 && ready_count(ep) == 0;
        put(fd, 1);
        ok = ok && ready_count(ep) == 1;
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    row("eventfd.epollet-rewrite", ok);
}

/* The waker of mio: an edge-triggered watch that is never read from, written to by another thread
 * and by a child, wakes the wait each time (and a wait finds nothing when nothing was written). */
static void *write_later(void *arg) {
    int fd = *(int *)arg;
    struct timespec t = {0, 60 * 1000000L};
    nanosleep(&t, NULL);
    return put(fd, 1) ? NULL : arg;
}

static void epollet_waker(void) {
    int fd = eventfd(0, EFD_NONBLOCK), ep = epoll_create1(0), ok = 0;
    if (fd >= 0 && ep >= 0) {
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = fd}}, out[2];
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0;
        for (int round = 0; ok && round < 4; round++) {
            pthread_t t;
            ok = pthread_create(&t, NULL, write_later, &fd) == 0;
            if (!ok) break;
            ok = epoll_wait(ep, out, 2, 3000) == 1 && out[0].data.fd == fd;
            void *failed;
            ok = pthread_join(t, &failed) == 0 && failed == NULL && ok;
            /* Nothing was written since: no edge. */
            ok = ok && epoll_wait(ep, out, 2, 0) == 0;
        }
        /* A write of another process is an edge too. */
        pid_t pid = ok ? fork() : -1;
        if (pid == 0) {
            struct timespec t = {0, 60 * 1000000L};
            nanosleep(&t, NULL);
            _exit(put(fd, 1) ? 0 : 1);
        }
        ok = ok && epoll_wait(ep, out, 2, 3000) == 1;
        if (pid > 0) {
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 && ok;
        }
        /* The counter never was read, so it holds what the writes made. */
        ok = ok && get(fd) == 5;
    }
    if (fd >= 0) close(fd);
    if (ep >= 0) close(ep);
    row("eventfd.epollet-waker", ok);
}

/* An edge-triggered watch of a pipe and of a unix socket is as it was: one edge for the data that
 * came, none until the data was read to EAGAIN and more came (the counts of the eventfds ride only
 * in the items of eventfds). */
static void epollet_pipe_socket(void) {
    int pp[2], sv[2], ep = epoll_create1(0), ok = 0;
    if (ep >= 0 && pipe2(pp, O_NONBLOCK) == 0 && socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0) {
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = pp[0]}}, out[4];
        ok = epoll_ctl(ep, EPOLL_CTL_ADD, pp[0], &ev) == 0;
        ev.data.fd = sv[0];
        ok = ok && epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &ev) == 0 && epoll_wait(ep, out, 4, 0) == 0;
        for (int round = 0; ok && round < 2; round++) {
            char b[8];
            ok = write(pp[1], "p", 1) == 1 && write(sv[1], "s", 1) == 1;
            ok = ok && epoll_wait(ep, out, 4, 1000) == 2;
            ok = ok && read(pp[0], b, sizeof b) == 1 && read(sv[0], b, sizeof b) == 1;
            ok = ok && read(pp[0], b, sizeof b) == -1 && errno == EAGAIN && read(sv[0], b, sizeof b) == -1 &&
                 errno == EAGAIN && epoll_wait(ep, out, 4, 0) == 0;
        }
        close(pp[0]), close(pp[1]), close(sv[0]), close(sv[1]);
    }
    if (ep >= 0) close(ep);
    row("eventfd.epollet-pipe-socket", ok);
}

static void fork_shared(void) {
    int fd = eventfd(0, 0), ok = 0;
    pid_t pid = fd < 0 ? -1 : fork();
    if (pid == 0) _exit(put(fd, 5) ? 0 : 1);
    if (pid > 0) {
        int status = 0;
        ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        /* The child's write is the parent's count (one object, not a copy). */
        ok = ok && get(fd) == 5;
    }
    if (fd >= 0) close(fd);
    row("eventfd.fork-shared", ok);
}

static void scm_shared(void) {
    int sv[2], fd = eventfd(0, 0), ok = 0;
    if (fd >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } u;
        char b = 'e';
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
        int got = -1;
        if (sendmsg(sv[0], &m, 0) == 1) {
            /* The sender closes its descriptor before the receive: the message holds it. */
            close(fd);
            memset(&m, 0, sizeof m);
            m.msg_iov = &iov;
            m.msg_iovlen = 1;
            m.msg_control = u.buf;
            m.msg_controllen = sizeof u.buf;
            if (recvmsg(sv[1], &m, 0) == 1 && (h = CMSG_FIRSTHDR(&m)) != NULL &&
                h->cmsg_type == SCM_RIGHTS)
                memcpy(&got, CMSG_DATA(h), sizeof got);
            fd = got;
        }
        if (got >= 0) {
            /* The received descriptor is the same counter, and the same description: a flag
             * set on it shows on a duplicate. */
            int twin = dup(got);
            ok = put(got, 6) && get(twin) == 6;
            ok = ok && fcntl(got, F_SETFL, O_NONBLOCK) == 0 && (fcntl(twin, F_GETFL) & O_NONBLOCK);
            ok = ok && get(got) == (uint64_t)-1 && errno == EAGAIN;
            if (twin >= 0) close(twin);
            close(got);
        }
        close(sv[0]);
        close(sv[1]);
    }
    row("eventfd.scm-shared", ok);
}

const char *fdx_self = "";

/* The child of exec-kept: the descriptor named by argv[3] holds 42. */
int fdx_eventfd_exec_child(char **argv) {
    int fd = atoi(argv[3]);
    return get(fd) == 42 ? 0 : 1;
}

static void exec_kept(void) {
    int fd = eventfd(0, 0), ok = 0;
    if (fd >= 0 && put(fd, 42)) {
        pid_t pid = fork();
        if (pid == 0) {
            char number[16], *args[5], *env[] = {NULL};
            snprintf(number, sizeof number, "%d", fd);
            args[0] = (char *)"posix-fdx";
            args[1] = (char *)"exec-eventfd";
            args[2] = (char *)"x";
            args[3] = number;
            args[4] = NULL;
            execve(fdx_self, args, env);
            _exit(2);
        }
        if (pid > 0) {
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
    }
    if (fd >= 0) close(fd);
    row("eventfd.exec-kept", ok);
}

static void blocking_wakes(void) {
    int fd = eventfd(0, 0), ok = 0;
    pid_t pid = fd < 0 ? -1 : fork();
    if (pid == 0) _exit(get(fd) == 9 ? 0 : 1);
    if (pid > 0) {
        struct timespec t = {0, 50 * 1000000L};
        nanosleep(&t, NULL);
        int status = 0;
        ok = put(fd, 9) && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
             WEXITSTATUS(status) == 0;
    }
    if (fd >= 0) close(fd);
    row("eventfd.blocking-wakes", ok);
}

/* The mode has the permission bits 0600 and the size 0; the file type of the descriptor is
 * not asked (Linux gives a regular file, the guest none). */
static void fstat_row(void) {
    int fd = eventfd(0, 0), ok = 0;
    struct stat st;
    if (fd >= 0 && fstat(fd, &st) == 0) ok = (st.st_mode & 0777) == 0600 && st.st_size == 0;
    if (fd >= 0) close(fd);
    row("eventfd.fstat", ok);
}

void fdx_eventfd(void) {
    read_resets();
    semaphore();
    short_buffer();
    max_einval();
    overflow();
    poll_in_out();
    epoll_level();
    epollet_rewrite();
    epollet_waker();
    epollet_pipe_socket();
    fork_shared();
    scm_shared();
    exec_kept();
    blocking_wakes();
    fstat_row();
}
