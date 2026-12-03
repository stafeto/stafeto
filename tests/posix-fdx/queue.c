/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The queue of messages that carry descriptions: sixteen in flight to one receiver, and the
 * readiness for writing that follows the queue. Linux bounds the queue by the memory of the
 * socket, so it accepts a seventeenth: the two rows that tell of the bound are departures
 * (departures.txt). */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* One byte with `n` copies of the descriptor `fd` in flight: the result of sendmsg. */
static int send_fds(int s, int fd, int n) {
    union {
        char buf[CMSG_SPACE(8 * sizeof(int))];
        struct cmsghdr align;
    } u;
    char b = 'm';
    struct iovec iov = {&b, 1};
    struct msghdr m;
    memset(&m, 0, sizeof m);
    memset(&u, 0, sizeof u);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = CMSG_SPACE(n * sizeof(int));
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(n * sizeof(int));
    for (int i = 0; i < n; i++) memcpy(CMSG_DATA(h) + i * sizeof(int), &fd, sizeof fd);
    return (int)sendmsg(s, &m, MSG_DONTWAIT);
}

static int send_fd(int s, int fd) { return send_fds(s, fd, 1); }

/* Takes one message and closes the descriptor it carried; the result of recvmsg. */
static int take(int s) {
    union {
        char buf[CMSG_SPACE(8 * sizeof(int))];
        struct cmsghdr align;
    } u;
    char b;
    struct iovec iov = {&b, 1};
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof u.buf;
    int n = (int)recvmsg(s, &m, MSG_DONTWAIT);
    struct cmsghdr *h = n == 1 ? CMSG_FIRSTHDR(&m) : NULL;
    if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS) {
        size_t count = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(h) + i * sizeof fd, sizeof fd);
            close(fd);
        }
    }
    return n;
}

static int writable(int s) {
    struct pollfd p = {s, POLLOUT, 0};
    return poll(&p, 1, 0) == 1 && (p.revents & POLLOUT) != 0;
}

/* A root may have 32 descriptions in flight: four messages of eight, the fifth is ETOOMANYREFS,
 * and a receive gives the share back. Linux counts them per user against the limit of open files
 * (the superuser has none), so it takes the fifth. */
static void share_per_root(void) {
    int sv[2], p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 || pipe(p) != 0) {
        row("scm.share-per-root", 0);
        return;
    }
    int sent = 0;
    while (sent < 4 && send_fds(sv[0], p[0], 8) == 1) sent++;
    int refused = send_fds(sv[0], p[0], 8) == -1 && errno == ETOOMANYREFS;
    int took = take(sv[1]) == 1;
    row("scm.share-per-root", sent == 4 && refused && took && send_fds(sv[0], p[0], 8) == 1);
    close(sv[0]);
    close(sv[1]);
    close(p[0]);
    close(p[1]);
    /* The service lets go of the descriptions of a closed socket in steps of its own: the rows
     * after this one start with no share in flight. */
    struct timespec t = {0, 200 * 1000000L};
    nanosleep(&t, NULL);
}

void fdx_queue(void) {
    share_per_root();
    int sv[2], p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 || pipe(p) != 0) {
        row("scm.queue-16", 0);
        row("scm.pollout-when-full", 0);
        row("scm.pollout-after-take", 0);
        return;
    }
    int sent = 0;
    while (sent < 16 && send_fd(sv[0], p[0]) == 1) sent++;
    /* Sixteen are accepted, the seventeenth is refused with EAGAIN (the queue is full). */
    int again = send_fd(sv[0], p[0]) == -1 && errno == EAGAIN;
    row("scm.queue-16", sent == 16 && again);
    row("scm.pollout-when-full", sent == 16 && !writable(sv[0]));
    int took = take(sv[1]) == 1;
    row("scm.pollout-after-take", took && writable(sv[0]) && send_fd(sv[0], p[0]) == 1);
    close(sv[0]);
    close(sv[1]);
    close(p[0]);
    close(p[1]);
}
