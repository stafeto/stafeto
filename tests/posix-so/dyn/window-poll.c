/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * poll, select and epoll on the descriptor of the windows (stafeto_windows_fd) together with a
 * socket, in a dynamic program on libc.so. Started by display-run ("window-poll"). Built with
 * -fno-builtin; every result is compared.
 *
 * The event that wakes the descriptor is the bit of the service that frees a buffer: a post of
 * the second buffer shows a frame, and the frame frees the first. (The probe has no right to
 * INJECT, so no key event is made: W3 and W10 of the plan are not run here.)
 *
 * W1 poll on {windows, socket} with nothing to report ends at its time with no revents
 * W2 a write to the socket wakes poll for the socket alone
 * W4 the freed buffer wakes poll, and its bit is taken by stafeto_windows_wait; the next poll is 0
 * W5 the socket and the windows together: one poll reports both
 * W6a epoll by level reports until the bits are taken
 * W6b epoll by edge reports each arrival once, a second arrival with no take reports again
 * W7 two threads in poll on the descriptor both wake, and a later wait still works
 * W8 dup looks at the same state, closing a copy closes no window, F_GETFD has both flags, F_SETFD
 *    without them is EINVAL, a child of fork has no descriptor
 * W9 the descriptor in SCM_RIGHTS is EOPNOTSUPP
 * W11 the delay from the post to the end of poll, 200 times
 * W12 a post from another thread at changing moments never leaves poll asleep
 * W13 select reports the descriptor in readfds and never in writefds or exceptfds
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <stafeto/window.h>

/* A hook of probe/libc.so: how many hints to wake a poll this process asked the composition
 * service for. */
extern uint32_t stafeto_window_hints_sent(void);

#define CHECK(cond)                                                                    \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            printf("window-poll: check failed at line %d: %s (errno %d)\n", __LINE__,  \
                   #cond, errno);                                                      \
            return 20;                                                                 \
        }                                                                              \
    } while (0)

#define SECOND 1000000000ull
#define WITHIN (30 * SECOND)

static long long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000000ll + t.tv_nsec;
}

static struct stafeto_window win;

/* Takes the bits of every window (the free buffers are applied to the masks). */
static uint32_t consume(void) {
    uint32_t bits[STAFETO_WINDOWS_MAX];
    uint32_t any = 0;
    for (int i = 0; i < 8; i++) {
        int mask = stafeto_windows_wait(0, bits);
        if (mask < 0) break;
        any |= (uint32_t)mask;
    }
    return any;
}

/* Posts the free buffer, which shows a frame (the second post frees the first buffer). */
static int trigger(void) {
    uint32_t f = stafeto_window_free_buffers(0);
    if (f == 0) return -1;
    return stafeto_window_post(0, (f & 1) ? 0 : 1, NULL, 0);
}

/* Nothing pending and a buffer free: the state each row starts from. The buffer on the screen is
 * not free until another is posted, so one buffer is free in the steady state. */
static int settle(void) {
    for (int i = 0; i < 100; i++) {
        consume();
        if (stafeto_window_free_buffers(0) != 0) return 0;
        struct timespec nap = {0, 20000000};
        nanosleep(&nap, NULL);
    }
    return -1;
}

static int posted;

/* A frame has been shown and the buffer of the frame before is free (its bit is the arrival). */
static int arrival(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    long long start = now_ns();
    int n = poll(&p, 1, 3000);
    /* A poll that ends at its time with the descriptor ready was not woken by the bit: the hint of
     * the service is what ends it in a few frames. */
    return n == 1 && (p.revents & POLLIN) && now_ns() - start < 1000000000ll;
}

/* One post of a free buffer. From the second post on the frame frees the buffer it replaces, which
 * is the arrival the descriptor reports; the first post has none to free. */
static int one_post(int fd) {
    if (settle() != 0 || trigger() != 0) return -1;
    posted++;
    if (posted < 2) return stafeto_window_shown(0, WITHIN) == 0 ? 0 : -1;
    return arrival(fd) ? 0 : -1;
}

/* A post that ends in an arrival of the descriptor. */
static int two_posts(int fd) {
    if (posted == 0 && one_post(fd) != 0) return -1;
    return one_post(fd);
}

struct poller {
    int fd;
    int rc;
    short revents;
};

static void *poll_thread(void *arg) {
    struct poller *p = arg;
    struct pollfd q = {p->fd, POLLIN, 0};
    p->rc = poll(&q, 1, 20000);
    p->revents = q.revents;
    return NULL;
}

static struct { int fd; long long delay_ms; } poster;

static void *post_thread(void *arg) {
    (void)arg;
    struct timespec nap = {0, poster.delay_ms * 1000000ll};
    nanosleep(&nap, NULL);
    trigger();
    return NULL;
}

int main(void) {
    int pair[2];
    struct pollfd set[2];
    uint32_t bits[STAFETO_WINDOWS_MAX];

    CHECK(stafeto_window_open(0, 0, 64, 64, STAFETO_WINDOW_XRGB8888, 2, 0, &win) == 0);
    int wfd = stafeto_windows_fd();
    CHECK(wfd >= 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    for (unsigned k = 0; k < 2; k++) memset(win.pixels[k], 0x55, win.stride * win.height);

    /* W1 */
    CHECK(settle() == 0);
    set[0] = (struct pollfd){wfd, POLLIN, 0};
    set[1] = (struct pollfd){pair[0], POLLIN, 0};
    long long t0 = now_ns();
    CHECK(poll(set, 2, 50) == 0);
    long long took = (now_ns() - t0) / 1000000;
    CHECK(took >= 45 && took < 1000);
    CHECK(set[0].revents == 0 && set[1].revents == 0);
    printf("window-poll: W1 poll on the windows and a socket with nothing ready ends at its time\n");

    /* W2 */
    CHECK(write(pair[1], "x", 1) == 1);
    set[0].revents = set[1].revents = 0;
    CHECK(poll(set, 2, 5000) == 1);
    CHECK((set[1].revents & POLLIN) && set[0].revents == 0);
    char c;
    CHECK(read(pair[0], &c, 1) == 1);
    printf("window-poll: W2 a write to the socket wakes poll for the socket alone\n");

    /* W4 */
    CHECK(two_posts(wfd) == 0);
    CHECK(consume() & 1);
    CHECK(poll(&set[0], 1, 0) == 0);
    printf("window-poll: W4 a freed buffer wakes poll, its bit is taken and the next poll is 0\n");

    /* W5 */
    CHECK(two_posts(wfd) == 0);
    CHECK(write(pair[1], "y", 1) == 1);
    set[0].revents = set[1].revents = 0;
    CHECK(poll(set, 2, 5000) == 2);
    CHECK((set[0].revents & POLLIN) && (set[1].revents & POLLIN));
    CHECK(read(pair[0], &c, 1) == 1);
    printf("window-poll: W5 the socket and the windows together give two ready descriptors\n");

    /* W13 */
    {
        fd_set rd, wr, ex;
        struct timeval tv = {5, 0};
        FD_ZERO(&rd);
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        FD_SET(wfd, &rd);
        FD_SET(wfd, &wr);
        FD_SET(wfd, &ex);
        int n = select(wfd + 1, &rd, &wr, &ex, &tv);
        CHECK(n >= 1);
        CHECK(FD_ISSET(wfd, &rd));
        CHECK(!FD_ISSET(wfd, &wr) && !FD_ISSET(wfd, &ex));
    }
    printf("window-poll: W13 select reports the windows in readfds and never in writefds or exceptfds\n");

    /* W6a */
    {
        int ep = epoll_create1(0);
        struct epoll_event ev = {EPOLLIN, {.fd = wfd}}, out[2];
        CHECK(ep >= 0);
        CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, wfd, &ev) == 0);
        CHECK(epoll_wait(ep, out, 2, 1000) == 1 && (out[0].events & EPOLLIN));
        CHECK(epoll_wait(ep, out, 2, 0) == 1);
        CHECK(consume() != 0);
        CHECK(epoll_wait(ep, out, 2, 0) == 0);
        close(ep);
    }
    printf("window-poll: W6a epoll by level reports until the bits are taken\n");

    /* W6b */
    {
        int ep = epoll_create1(0);
        struct epoll_event ev = {EPOLLIN | EPOLLET, {.fd = wfd}}, out[2];
        CHECK(settle() == 0);
        CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, wfd, &ev) == 0);
        CHECK(epoll_wait(ep, out, 2, 0) == 0);
        CHECK(two_posts(wfd) == 0);
        CHECK(epoll_wait(ep, out, 2, 5000) == 1);
        /* No take: nothing new, nothing reported. */
        CHECK(epoll_wait(ep, out, 2, 100) == 0);
        /* The bits taken, a second arrival is a second event. */
        CHECK(consume() != 0);
        CHECK(one_post(wfd) == 0);
        CHECK(epoll_wait(ep, out, 2, 5000) == 1);
        consume();
        close(ep);
    }
    printf("window-poll: W6b epoll by edge reports each arrival once\n");

    /* W7 */
    {
        struct poller a = {wfd, 0, 0}, b = {wfd, 0, 0};
        pthread_t ta, tb, tp;
        CHECK(settle() == 0);
        CHECK(pthread_create(&ta, NULL, poll_thread, &a) == 0);
        CHECK(pthread_create(&tb, NULL, poll_thread, &b) == 0);
        struct timespec nap = {0, 200000000};
        nanosleep(&nap, NULL);
        poster.delay_ms = 0;
        CHECK(pthread_create(&tp, NULL, post_thread, NULL) == 0);
        CHECK(pthread_join(ta, NULL) == 0 && pthread_join(tb, NULL) == 0);
        pthread_join(tp, NULL);
        CHECK(a.rc == 1 && b.rc == 1 && (a.revents & POLLIN) && (b.revents & POLLIN));
        CHECK(consume() != 0);
        /* The threads are gone and gave the hint place up: the first wait of this thread claims it
         * and asks for one hint, and its later waits ask for none. */
        uint32_t before = stafeto_window_hints_sent();
        CHECK(one_post(wfd) == 0);
        CHECK(consume() != 0);
        CHECK(one_post(wfd) == 0);
        CHECK(stafeto_window_hints_sent() - before <= 1);
        CHECK(stafeto_window_hints_sent() - before == 1);
    }
    printf("window-poll: W7 two threads in poll on the descriptor both wake\n");

    /* W8 */
    {
        int copy = dup(wfd);
        CHECK(copy >= 0 && copy != wfd);
        CHECK(settle() == 0);
        CHECK(two_posts(copy) == 0);
        CHECK(consume() != 0);
        int flags = fcntl(wfd, F_GETFD);
        CHECK(flags >= 0 && (flags & FD_CLOEXEC));
        CHECK(fcntl(copy, F_GETFD) & FD_CLOEXEC);
        errno = 0;
        CHECK(fcntl(wfd, F_SETFD, 0) == -1 && errno == EINVAL);
        CHECK(close(copy) == 0);
        CHECK(stafeto_window_free_buffers(0) != 0);
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            errno = 0;
            struct pollfd p = {wfd, POLLIN, 0};
            _exit(poll(&p, 1, 0) == 1 && (p.revents & POLLNVAL) ? 0 : 3);
        }
        int status = 0;
        CHECK(waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    printf("window-poll: W8 dup looks at the same state, flags are fixed, a forked child has none\n");

    /* W9 */
    {
        char data = 'w';
        struct iovec iov = {&data, 1};
        char control[CMSG_SPACE(sizeof(int))];
        struct msghdr m;
        memset(&m, 0, sizeof m);
        memset(control, 0, sizeof control);
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = control;
        m.msg_controllen = sizeof control;
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(h), &wfd, sizeof(int));
        errno = 0;
        CHECK(sendmsg(pair[1], &m, 0) == -1 && errno == EOPNOTSUPP);
    }
    printf("window-poll: W9 the descriptor in SCM_RIGHTS is EOPNOTSUPP\n");

    /* W11: the delay from a post to the end of the wait, by poll on the descriptor and by
     * stafeto_windows_wait, one after the other 200 times each. The frame of the window is most of
     * it; poll may add one turn of the wait to the direct call and no more. */
    {
        long long by_poll[200], by_wait[200];
        CHECK(two_posts(wfd) == 0);
        /* The two ways run in turn, the order swapped at each round, so that the position in
         * the round (the phase of the frame the post falls in) favours neither. */
        for (int i = 0; i < 200; i++) {
            for (int step = 0; step < 2; step++) {
                int by_poll_now = ((i + step) & 1) == 0;
                CHECK(settle() == 0);
                long long start = now_ns();
                CHECK(trigger() == 0);
                posted++;
                if (by_poll_now) {
                    CHECK(arrival(wfd));
                    by_poll[i] = (now_ns() - start) / 1000;
                } else {
                    CHECK(stafeto_windows_wait(3 * SECOND, bits) >= 0);
                    by_wait[i] = (now_ns() - start) / 1000;
                }
                consume();
            }
        }
        long long *both[2] = {by_poll, by_wait};
        for (int k = 0; k < 2; k++)
            for (int a = 1; a < 200; a++)
                for (int b = a; b > 0 && both[k][b - 1] > both[k][b]; b--) {
                    long long t = both[k][b];
                    both[k][b] = both[k][b - 1];
                    both[k][b - 1] = t;
                }
        long long sum_p = 0, sum_w = 0;
        for (int a = 0; a < 200; a++) {
            sum_p += by_poll[a];
            sum_w += by_wait[a];
        }
        printf("window-poll: W11 the delay from the post to the end of poll over 200 runs: worst %lld us, 99th %lld us, mean %lld us; "
               "of stafeto_windows_wait: worst %lld us, 99th %lld us, mean %lld us; mean difference %lld us\n",
               by_poll[199], by_poll[197], sum_p / 200, by_wait[199], by_wait[197], sum_w / 200,
               sum_p / 200 - sum_w / 200);
        /* The 99th is the third largest of 200 values that fall on the steps of the guest's frame
         * clock, a step is 1 to 2 ms, so a gate of 1 ms on it fails by chance in one run of three:
         * the mean carries the 1 ms, and the 99th the step. */
        CHECK(sum_p / 200 <= sum_w / 200 + 1000);
        CHECK(by_poll[197] <= by_wait[197] + 2000);
    }

    /* W12 */
    {
        for (int i = 0; i < 100; i++) {
            pthread_t tp;
            struct poller a = {wfd, 0, 0};
            pthread_t ta;
            CHECK(settle() == 0);
            poster.delay_ms = i % 7;
            CHECK(pthread_create(&ta, NULL, poll_thread, &a) == 0);
            CHECK(pthread_create(&tp, NULL, post_thread, NULL) == 0);
            long long start = now_ns();
            CHECK(pthread_join(ta, NULL) == 0);
            pthread_join(tp, NULL);
            CHECK(a.rc == 1);
            CHECK(now_ns() - start < (long long)(10 * SECOND));
            consume();
        }
    }
    printf("window-poll: W12 a post at changing moments never leaves poll asleep\n");

    /* W14: a window opens after the last one closed: poll wakes on its freed buffer. */
    {
        /* This thread polls first, so that the service holds its hint (the threads of W12 held the
         * place before). */
        CHECK(one_post(wfd) == 0);
        CHECK(settle() == 0);
        CHECK(stafeto_window_close(0) == 0);
        posted = 0;
        CHECK(stafeto_window_open(0, 0, 64, 64, STAFETO_WINDOW_XRGB8888, 2, 0, &win) == 0);
        for (unsigned k = 0; k < 2; k++) memset(win.pixels[k], 0x33, win.stride * win.height);
        CHECK(two_posts(wfd) == 0);
        CHECK(consume() != 0);
    }
    printf("window-poll: W14 a window opened after the last one closed wakes poll on its freed buffer\n");

    /* W15: no window open: a poll for 100 ms sends at most one WAKE and ends at its time. */
    {
        CHECK(settle() == 0);
        CHECK(stafeto_window_close(0) == 0);
        uint32_t before = stafeto_window_hints_sent();
        long long start = now_ns();
        struct pollfd p = {wfd, POLLIN, 0};
        CHECK(poll(&p, 1, 100) == 0);
        long long took = (now_ns() - start) / 1000000;
        uint32_t sent = stafeto_window_hints_sent() - before;
        printf("window-poll: count for W15: poll for 100 ms ended after %lld ms with %u WAKE sent\n", took, (unsigned)sent);
        CHECK(took >= 95 && took < 1000);
        CHECK(sent <= 1);
        printf("window-poll: W15 no window open: poll for 100 ms ended after %lld ms with %u WAKE sent\n", took, (unsigned)sent);
    }

    errno = 0;
    CHECK(stafeto_windows_wait(0, bits) == -1 && errno == EBADF);
    printf("window-poll: ok\n");
    return 0;
}
