/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <poll.h>
#include <sys/epoll.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <stdio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

int stafeto_watch_start(const uint32_t *, const uint32_t *, uint32_t, uint64_t *, uint32_t *);
int stafeto_watch_keyed(uint32_t, uint64_t, uint32_t, uint32_t, uint32_t *, uint32_t);
int stafeto_watch_bit(uint64_t);
int stafeto_watch_full_pipe(uint32_t, uint32_t);
int stafeto_watch_full_tty(uint32_t, uint32_t);
void stafeto_watch_close_channel(void);
int stafeto_watch_stats(uint32_t, uint32_t);
int stafeto_watch_kill_pipe(uint32_t);
int stafeto_pipe_page(uint32_t, uint32_t);
int stafeto_poll_level(uint32_t);
uint64_t stafeto_poll_leaks(void);
uint64_t stafeto_poll_queued(void);
uint64_t stafeto_poll_sleeps(void);
int stafeto_poll_post(void);
uint64_t stafeto_poll_timer_creates(void);
int stafeto_poll_has_timer(void);
int stafeto_poll_replace_timer(void);
#define CHECK(c) do { if (!(c)) { printf("posix-poll: line %d: %s errno %d\n", __LINE__, #c, errno); fflush(stdout); return 20; } } while (0)
#define IN 1u
#define OUT 4u
#define HUP 16u

static volatile int churn_stop;
static void *churn_writer(void *arg) {
    int fd = *(int *)arg;
    unsigned n = 0;
    while (!churn_stop) {
        struct timespec delay = {0, (long)(n++ % 3) * 400000L};
        nanosleep(&delay, NULL);
        if (write(fd, "x", 1) < 0) break;
    }
    return NULL;
}

/* Every poll and select makes notification sessions on the thread's channel,
 * and the late wakeups and the CLIENT_GONE of the ones it leaves must not stay
 * queued there: each holds a source place, 1 024 of them end every wait with
 * EAGAIN (stafeto-design#569). */
static int channel_stays_empty(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    pthread_t writer;
    churn_stop = 0;
    CHECK(pthread_create(&writer, NULL, churn_writer, &ends[1]) == 0);
    for (int i = 0; i < 300; i++) {
        char buf[64];
        if (i % 2) {
            struct pollfd pf = { ends[0], POLLIN, 0 };
            CHECK(poll(&pf, 1, 5) >= 0);
        } else {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(ends[0], &rd);
            struct timeval tv = { 0, 5000 };
            CHECK(select(ends[0] + 1, &rd, NULL, NULL, &tv) >= 0);
        }
        uint64_t queued = stafeto_poll_queued();
        if (queued != 0) printf("posix-poll: %llu notifications queued after wait %d\n", (unsigned long long)queued, i);
        CHECK(queued == 0);
        struct pollfd now = { ends[0], POLLIN, 0 };
        if (poll(&now, 1, 0) == 1) CHECK(read(ends[0], buf, sizeof buf) >= 1);
    }
    churn_stop = 1;
    CHECK(pthread_join(writer, NULL) == 0);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    return 0;
}

static int service_watches(void) {
    int first[2], second[2];
    CHECK(pipe(first) == 0 && pipe(second) == 0);
    uint32_t fds[32], events[32], ready[32];
    uint64_t key, keys[8];
    int alias = dup(first[0]);
    CHECK(alias >= 0);
    for (unsigned i = 0; i < 32; i++) { fds[i] = i % 2 ? alias : first[0]; events[i] = i % 4 == 1 ? OUT : (i % 2 ? 0 : IN); }
    CHECK(stafeto_watch_start(fds, events, 32, &key, ready) == 1 && key != 0);
    CHECK(stafeto_watch_keyed(first[0], key, 0, 1, ready, 32) == 1);
    CHECK(write(first[1], "x", 1) == 1);
    CHECK(stafeto_watch_bit(key) == 0);
    CHECK(stafeto_watch_keyed(first[0], key, 0, 0, ready, 32) == 0);
    for (unsigned i = 0; i < 32; i++) CHECK(ready[i] == (i % 2 ? 0 : IN));
    CHECK(close(first[1]) == 0);
    CHECK(stafeto_watch_keyed(first[0], key, 1, 0, ready, 32) == 0);
    for (unsigned i = 0; i < 32; i++) CHECK(ready[i] == (i % 2 ? HUP : IN | HUP));
    CHECK(stafeto_watch_keyed(first[0], key, 1, 0, ready, 32) < 0);
    char byte;
    CHECK(read(first[0], &byte, 1) == 1 && byte == 'x');
    int reused_fd = first[0];
    uint64_t old_key = key;
    CHECK(close(alias) == 0 && close(first[0]) == 0);
    CHECK(pipe(first) == 0 && first[0] == reused_fd);
    fds[0] = first[0]; events[0] = IN;
    CHECK(stafeto_watch_start(fds, events, 1, &key, ready) == 1);
    CHECK((uint32_t)key == (uint32_t)old_key && (key >> 32) != (old_key >> 32));
    CHECK(stafeto_watch_keyed(first[0], key, 0, 1, ready, 1) == 1);
    CHECK(write(first[1], "n", 1) == 1 && stafeto_watch_bit(key) == 0);
    CHECK(stafeto_watch_keyed(first[0], key, 1, 0, ready, 1) == 0 && ready[0] == IN);
    CHECK(read(first[0], &byte, 1) == 1 && byte == 'n');
    CHECK(close(first[0]) == 0 && close(first[1]) == 0);

    fds[0] = second[0]; events[0] = IN;
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &keys[i], ready) == 1);
    CHECK(stafeto_watch_start(fds, events, 1, &key, ready) == -EAGAIN);
    CHECK(pipe(first) == 0);
    fds[0] = first[0]; fds[1] = second[0]; events[1] = IN;
    CHECK(stafeto_watch_start(fds, events, 2, &key, ready) == -EAGAIN);
    fds[0] = first[0];
    uint64_t rollback[8];
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &rollback[i], ready) == 1);
    CHECK(stafeto_watch_start(fds, events, 1, &key, ready) == -EAGAIN);
    for (unsigned i = 0; i < 8; i++) {
        CHECK(stafeto_watch_keyed(first[0], rollback[i], 1, 0, ready, 1) == 0);
        CHECK(ready[0] == 0);
        CHECK(stafeto_watch_keyed(second[0], keys[i], 1, 0, ready, 1) == 0);
    }
    CHECK(stafeto_watch_full_pipe(first[0], 0) == 0);
    CHECK(stafeto_watch_full_pipe(first[0], 1) == 0);
    CHECK(close(first[0]) == 0 && close(first[1]) == 0);
    CHECK(close(second[0]) == 0 && close(second[1]) == 0);

    int tty = open("/dev/console", O_RDWR | O_NOCTTY);
    CHECK(tty >= 0);
    struct termios old, raw;
    CHECK(tcgetattr(tty, &old) == 0);
    raw = old; raw.c_lflag &= ~ICANON; raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 1;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    /* The terminal's Watch holds 16 elements at most (proto_tty
     * WATCH_MAX); a longer one is refused. */
    for (unsigned i = 0; i < 17; i++) { fds[i] = tty; events[i] = IN; }
    CHECK(stafeto_watch_start(fds, events, 17, &key, ready) < 0);
    for (unsigned i = 0; i < 16; i++) { fds[i] = tty; events[i] = IN; }
    CHECK(stafeto_watch_start(fds, events, 16, &key, ready) == 1);
    CHECK(stafeto_watch_keyed(tty, key, 0, 1, ready, 16) == 1);
    raw.c_cc[VTIME] = 0;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    CHECK(stafeto_watch_bit(key) == 0);
    CHECK(stafeto_watch_keyed(tty, key, 0, 0, ready, 16) == 0);
    CHECK(stafeto_watch_keyed(tty, key, 1, 0, ready, 16) == 0);
    for (unsigned i = 0; i < 16; i++) CHECK(ready[i] == IN);
    CHECK(stafeto_watch_full_tty(tty, 0) == 0);
    CHECK(stafeto_watch_full_tty(tty, 1) == 0);
    CHECK(tcsetattr(tty, TCSANOW, &old) == 0);
    CHECK(close(tty) == 0);
    return 0;
}

struct writer { int fd; int signal; pthread_t target; int close_fd; };
static void *wake_writer(void *arg) {
    struct writer *w = arg;
    struct timespec pause = {0, 2000000};
    if (nanosleep(&pause, NULL) != 0) return (void *)1;
    if (w->close_fd >= 0 && close(w->close_fd) != 0) return (void *)1;
    if (w->signal) return (void *)(intptr_t)pthread_kill(w->target, w->signal);
    return write(w->fd, "p", 1) == 1 ? NULL : (void *)1;
}
/* A poll and a select of 64 descriptions (#371): the library splits them into
 * Watches of the pipe service of 32. A session has 32 ends of pipes, so sixteen
 * pipes are made and their ends copied onto the other numbers of the table
 * (copies cost no share): 61 descriptors name 32 ends. The poll has 64
 * elements, the last of which is the read end of the only pipe with data; a
 * select names 59 descriptors and finds the same one. Sixty-five elements are
 * refused. */
static int wide_sets(void) {
    for (int fd = 3; fd < 64; fd++) close(fd);
    int ends[16][2];
    for (int i = 0; i < 16; i++) CHECK(pipe(ends[i]) == 0);
    /* Copies of the read ends of the pipes without data, on 35 to 62; the
     * copy of the read end of the last pipe is 63. */
    int silent[64], count = 0;
    for (int i = 0; i < 15; i++) { silent[count++] = ends[i][0]; silent[count++] = ends[i][1]; }
    for (int fd = 35; fd < 63; fd++) {
        CHECK(dup2(ends[fd % 15][0], fd) == fd);
        silent[count++] = fd;
    }
    int last = 63;
    CHECK(dup2(ends[15][0], last) == last);
    struct pollfd items[65];
    for (int i = 0; i < 63; i++) items[i] = (struct pollfd){silent[i % count], POLLIN, 77};
    items[63] = (struct pollfd){last, POLLIN, 77};
    CHECK(poll(items, 64, 3) == 0);
    for (int i = 0; i < 64; i++) CHECK(items[i].revents == 0);
    CHECK(write(ends[15][1], "w", 1) == 1);
    CHECK(poll(items, 64, 3) == 1);
    for (int i = 0; i < 64; i++) CHECK(items[i].revents == (i == 63 ? POLLIN : 0));
    /* A wakeup of the second Watch (label 4): the poll waits with a long
     * timeout, a thread writes to the last pipe 20 ms later, and the poll
     * comes back long before the timeout. */
    char byte;
    CHECK(read(ends[15][0], &byte, 1) == 1);
    struct writer late = {ends[15][1], 0, 0, -1};
    struct timespec t0, t1;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
    pthread_t pusher;
    CHECK(pthread_create(&pusher, NULL, wake_writer, &late) == 0);
    CHECK(poll(items, 64, 2000) == 1);
    CHECK(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
    CHECK(pthread_join(pusher, NULL) == 0);
    for (int i = 0; i < 64; i++) CHECK(items[i].revents == (i == 63 ? POLLIN : 0));
    CHECK((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < 1000);
    fd_set reads, writes;
    FD_ZERO(&reads); FD_ZERO(&writes);
    for (int i = 0; i < 15; i++) FD_SET(ends[i][1], &writes);
    for (int fd = 35; fd < 63; fd++) FD_SET(fd, &reads);
    for (int i = 0; i < 15; i++) FD_SET(ends[i][0], &reads);
    FD_SET(last, &reads);
    struct timeval none = {0, 0};
    /* The 15 write ends are ready for writing; of the reads, the last. */
    CHECK(select(64, &reads, &writes, NULL, &none) == 16);
    CHECK(FD_ISSET(last, &reads));
    for (int i = 0; i < 15; i++) CHECK(!FD_ISSET(ends[i][0], &reads) && FD_ISSET(ends[i][1], &writes));
    for (int i = 0; i < 65; i++) items[i] = (struct pollfd){last, POLLIN, 77};
    /* More than 64 entries go through the engine of epoll: all are answered. */
    CHECK(poll(items, 65, 0) == 65);
    for (int i = 0; i < 65; i++) CHECK(items[i].revents == POLLIN);
    for (int fd = 3; fd < 64; fd++) close(fd);
    printf("posix-poll: poll and select of 64 descriptions ok\n");
    return 0;
}

/* The worst Watch of the terminal: 32 different open descriptions of the
 * console in one poll, which the library splits into two Watches of 16.
 * The first 32 descriptors are closed and the console
 * is opened on each of them (0, 1 and 2 are then descriptions of their
 * own). The first poll waits and pins them all; the second answers by
 * position. A 65th element is answered. */
static int tty_distinct_watches(void) {
    fflush(stdout);
    for (int fd = 0; fd < 32; fd++) close(fd);
    struct pollfd p[65];
    for (int i = 0; i < 32; i++) {
        int fd = open("/dev/console", O_RDWR | O_NOCTTY);
        CHECK(fd == i);
        p[i].fd = fd; p[i].events = POLLIN; p[i].revents = 77;
    }
    struct termios old, raw;
    CHECK(tcgetattr(0, &old) == 0);
    raw = old; raw.c_lflag &= ~ICANON; raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSANOW, &raw) == 0);
    /* The steps grow with the number of different descriptions: one,
     * sixteen (one Watch), then 32 (two Watches of 16). */
    struct pollfd same[16];
    for (int i = 0; i < 16; i++) same[i] = (struct pollfd){p[0].fd, POLLIN, 77};
    printf("posix-poll: tty poll of 16 elements, 1 description\n");
    CHECK(poll(same, 16, 3) == 0);
    printf("posix-poll: tty poll of 16 elements, 16 descriptions\n");
    CHECK(poll(p, 16, 3) == 0);
    printf("posix-poll: tty poll of 32 elements, 32 descriptions\n");
    CHECK(poll(p, 32, 3) == 0);
    for (int i = 0; i < 32; i++) CHECK(p[i].revents == 0);
    p[3].events = POLLOUT; p[20].events = POLLOUT;
    CHECK(poll(p, 32, 3) == 2);
    for (int i = 0; i < 32; i++) CHECK(p[i].revents == (i == 3 || i == 20 ? POLLOUT : 0));
    /* Three Watches of 16 (33 elements) answer, and so do 65 (the engine of
     * epoll takes the 32 descriptions of the console once each). */
    p[3].events = POLLIN; p[20].events = POLLIN;
    p[32] = p[0];
    CHECK(poll(p, 33, 3) == 0);
    for (int i = 33; i < 65; i++) p[i] = p[0];
    CHECK(poll(p, 65, 0) == 0);
    for (int i = 0; i < 65; i++) CHECK(p[i].revents == 0);
    CHECK(tcsetattr(0, TCSANOW, &old) == 0);
    for (int fd = 3; fd < 32; fd++) CHECK(close(fd) == 0);
    return 0;
}

static void *blocking_wait(void *arg) {
    struct pollfd *fds = arg;
    return (void *)(intptr_t)poll(fds, 2, -1);
}
static volatile sig_atomic_t caught, nested;
static void handler(int signal) { (void)signal; caught++; }
static void nested_handler(int signal) {
    (void)signal;
    struct pollfd local = {-1, POLLIN, 77};
    nested = poll(&local, 1, 1) == 0 && local.revents == 0;
    caught++;
}
static uint64_t monotonic_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return (uint64_t)t.tv_sec * 1000000000u + t.tv_nsec;
}

struct lower_writer { int fd; int ready; };
static void *lower_write(void *arg) {
    struct lower_writer *w = arg;
    if (stafeto_poll_level(28) != 0) {
        __atomic_store_n(&w->ready, -1, __ATOMIC_RELEASE);
        return (void *)1;
    }
    __atomic_store_n(&w->ready, 1, __ATOMIC_RELEASE);
    struct timespec delay = {0, 20000000};
    if (nanosleep(&delay, NULL) != 0) return (void *)1;
    return write(w->fd, "L", 1) == 1 ? NULL : (void *)1;
}

/* A spinning reader at 30 would starve this already registered writer
 * at 28. The ordinary poll must block until the actual byte arrives. */
static int lower_writer_ready(void) {
    CHECK(stafeto_poll_level(30) == 0);
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct lower_writer w = {.fd = ends[1], .ready = 0};
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, lower_write, &w) == 0);
    uint64_t began = monotonic_ns();
    while (__atomic_load_n(&w.ready, __ATOMIC_ACQUIRE) == 0) {
        struct timespec delay = {0, 1000000};
        CHECK(monotonic_ns() - began < 1000000000 && nanosleep(&delay, NULL) == 0);
    }
    CHECK(__atomic_load_n(&w.ready, __ATOMIC_ACQUIRE) == 1);
    struct pollfd p = {ends[0], POLLIN, 0};
    began = monotonic_ns();
    CHECK(poll(&p, 1, 1000) == 1 && p.revents == POLLIN);
    CHECK(monotonic_ns() - began < 1000000000);
    char byte;
    void *result;
    CHECK(read(ends[0], &byte, 1) == 1 && byte == 'L');
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: reader 30 receives the real byte from writer 28 before timeout\n");
    return 0;
}
static volatile int cleanup_mask_restored;
struct masked_wait { struct pollfd *fds; int select_call; };
static void cancelled_mask(void *unused) {
    (void)unused;
    sigset_t after;
    cleanup_mask_restored = pthread_sigmask(SIG_SETMASK, NULL, &after) == 0 && sigismember(&after, SIGUSR1) == 1;
}
static void *masked_wait(void *arg) {
    struct masked_wait *input = arg;
    sigset_t block, empty;
    sigemptyset(&block); sigaddset(&block, SIGUSR1); sigemptyset(&empty);
    if (pthread_sigmask(SIG_BLOCK, &block, NULL) != 0) return (void *)1;
    pthread_cleanup_push(cancelled_mask, NULL);
    if (input->select_call) {
        fd_set reads; FD_ZERO(&reads);
        int max = 0;
        for (int i = 0; i < 2; i++) { FD_SET(input->fds[i].fd, &reads); if (input->fds[i].fd > max) max = input->fds[i].fd; }
        pselect(max + 1, &reads, NULL, NULL, NULL, &empty);
    } else ppoll(input->fds, 2, NULL, &empty);
    pthread_cleanup_pop(0);
    return (void *)2;
}


static int frontends(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct pollfd p[4] = {{ends[0], POLLIN, 77}, {ends[0], 0, 77}, {-1, POLLIN, 77}, {999, 0, 77}};
    CHECK(poll(p, 4, 0) == 1 && p[3].revents == POLLNVAL && p[0].revents == 0 && p[2].revents == 0);
    p[3].fd = -1;
    pthread_t worker;
    struct writer w = {ends[1], 0, pthread_self(), -1};
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    CHECK(poll(p, 4, 100) == 1 && p[0].revents == POLLIN && p[1].revents == 0);
    void *result;
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    char byte;
    CHECK(read(ends[0], &byte, 1) == 1 && byte == 'p');
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    fd_set ready_read; FD_ZERO(&ready_read); FD_SET(ends[0], &ready_read);
    struct timeval remaining = {0, 100000};
    CHECK(select(ends[0] + 1, &ready_read, NULL, NULL, &remaining) == 1 && FD_ISSET(ends[0], &ready_read));
    CHECK(remaining.tv_sec == 0 && remaining.tv_usec > 0 && remaining.tv_usec < 100000);
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    CHECK(read(ends[0], &byte, 1) == 1 && byte == 'p');
    CHECK(close(ends[1]) == 0);
    CHECK(poll(p, 4, 0) == 2 && (p[0].revents & POLLHUP) && p[1].revents == POLLHUP);
    CHECK(close(ends[0]) == 0);
    CHECK(pipe(ends) == 0 && close(ends[0]) == 0);
    struct pollfd broken = {ends[1], 0, 77};
    CHECK(poll(&broken, 1, 0) == 1 && broken.revents == POLLERR);
    CHECK(close(ends[1]) == 0);
    CHECK(pipe(ends) == 0);
    p[0] = (struct pollfd){ends[0], POLLIN, 77};
    w.fd = ends[1]; w.close_fd = ends[0];
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    CHECK(poll(p, 1, 100) == 1 && p[0].revents == POLLIN);
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    broken = (struct pollfd){ends[1], 0, 77};
    CHECK(poll(&broken, 1, 0) == 1 && broken.revents == POLLERR);
    CHECK(close(ends[1]) == 0);
    w.close_fd = -1;
    int file = open("/bin/posix-poll", O_RDONLY);
    CHECK(file >= 0);
    fd_set readset, writeset, exceptset;
    FD_ZERO(&readset); FD_ZERO(&writeset); FD_ZERO(&exceptset);
    FD_SET(file, &exceptset);
    struct timeval zero = {0, 0};
    CHECK(select(file + 1, NULL, NULL, &exceptset, &zero) == 1 && FD_ISSET(file, &exceptset));
    FD_SET(file, &readset); FD_SET(file, &writeset); FD_SET(file, &exceptset);
    CHECK(select(file + 1, &readset, &writeset, &exceptset, &zero) == 3);
    int null = open("/dev/null", O_RDWR), random = open("/dev/urandom", O_RDONLY);
    CHECK(null >= 0 && random >= 0);
    FD_ZERO(&exceptset); FD_SET(null, &exceptset);
    CHECK(select(null + 1, NULL, NULL, &exceptset, &zero) == 0);
    FD_ZERO(&exceptset); FD_SET(random, &exceptset);
    CHECK(select(random + 1, NULL, NULL, &exceptset, &zero) == 0);
    CHECK(close(null) == 0 && close(random) == 0);
    struct pollfd regular = {file, POLLPRI, 99};
    CHECK(poll(&regular, 1, 0) == 0 && regular.revents == 0);
    int bad = file;
    CHECK(close(file) == 0);
    FD_ZERO(&readset); FD_SET(bad, &readset);
    fd_set before = readset;
    struct timeval time = {0, 123456}, saved = time;
    errno = 0;
    CHECK(select(bad + 1, &readset, NULL, NULL, &time) == -1 && errno == EBADF);
    CHECK(memcmp(&readset, &before, sizeof before) == 0 && memcmp(&time, &saved, sizeof time) == 0);
    CHECK(select(-1, NULL, NULL, NULL, &zero) == -1 && errno == EINVAL);
    FD_ZERO(&readset); for (int i = 0; i <= 32; i++) FD_SET(i, &readset); before = readset;
    CHECK(select(33, &readset, NULL, NULL, &time) == -1 && errno == EBADF);
    CHECK(memcmp(&readset, &before, sizeof before) == 0 && memcmp(&time, &saved, sizeof time) == 0);
    struct timespec ns = {0, 1234567}, ns_before = ns;
    uint64_t start = monotonic_ns();
    CHECK(ppoll(NULL, 0, &ns, NULL) == 0 && monotonic_ns() - start >= 1234567);
    CHECK(memcmp(&ns, &ns_before, sizeof ns) == 0);
    CHECK(pselect(0, NULL, NULL, NULL, &ns, NULL) == 0);
    CHECK(memcmp(&ns, &ns_before, sizeof ns) == 0);
    for (unsigned i = 0; i < 48; i++) CHECK(poll(NULL, 0, 1) == 0);
    ns.tv_nsec = 1000000000;
    CHECK(ppoll(NULL, 0, &ns, NULL) == -1 && errno == EINVAL);
    CHECK(pipe(ends) == 0);
    struct sigaction action;
    memset(&action, 0, sizeof action); action.sa_handler = handler; action.sa_flags = SA_RESTART;
    CHECK(sigemptyset(&action.sa_mask) == 0 && sigaction(SIGUSR1, &action, NULL) == 0);
    w.signal = SIGUSR1;
    p[0] = (struct pollfd){ends[0], POLLIN, 77};
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    errno = 0;
    CHECK(poll(p, 1, 100) == -1 && errno == EINTR && caught == 1 && p[0].revents == 77);
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    sigset_t blocked, original, empty, after;
    CHECK(sigemptyset(&blocked) == 0 && sigaddset(&blocked, SIGUSR1) == 0 && sigemptyset(&empty) == 0);
    CHECK(pthread_sigmask(SIG_BLOCK, &blocked, &original) == 0);
    CHECK(pthread_kill(pthread_self(), SIGUSR1) == 0 && caught == 1);
    ns = (struct timespec){0, 100000000}; ns_before = ns;
    CHECK(ppoll(p, 1, &ns, &empty) == -1 && errno == EINTR && caught == 2);
    CHECK(memcmp(&ns, &ns_before, sizeof ns) == 0 && p[0].revents == 77);
    CHECK(pthread_sigmask(SIG_SETMASK, NULL, &after) == 0 && sigismember(&after, SIGUSR1) == 1);
    CHECK(pthread_kill(pthread_self(), SIGUSR1) == 0 && caught == 2);
    FD_ZERO(&readset); FD_SET(ends[0], &readset); before = readset;
    CHECK(pselect(ends[0] + 1, &readset, NULL, NULL, &ns, &empty) == -1 && errno == EINTR && caught == 3);
    CHECK(memcmp(&readset, &before, sizeof before) == 0 && memcmp(&ns, &ns_before, sizeof ns) == 0);
    CHECK(pthread_sigmask(SIG_SETMASK, NULL, &after) == 0 && sigismember(&after, SIGUSR1) == 1);
    CHECK(pthread_sigmask(SIG_SETMASK, &original, NULL) == 0);
    action.sa_handler = nested_handler;
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    CHECK(poll(p, 1, 100) == -1 && errno == EINTR && nested == 1 && caught == 4);
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    int tty = open("/dev/console", O_RDWR | O_NOCTTY);
    CHECK(tty >= 0 && pipe(ends) == 0);
    struct termios old, raw;
    CHECK(tcgetattr(tty, &old) == 0);
    raw = old; raw.c_lflag &= ~ICANON; raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 1;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    p[0] = (struct pollfd){ends[0], POLLIN, 99}; p[1] = (struct pollfd){tty, POLLIN, 99};
    w.fd = ends[1]; w.signal = 0;
    CHECK(pthread_create(&worker, NULL, wake_writer, &w) == 0);
    CHECK(poll(p, 2, 100) == 1 && p[0].revents == POLLIN && p[1].revents == 0);
    CHECK(pthread_join(worker, &result) == 0 && result == NULL);
    CHECK(read(ends[0], &byte, 1) == 1 && byte == 'p');
    uint32_t fds[1] = {(uint32_t)tty}, events[1] = {IN}, ready[1];
    uint64_t keys[8], key;
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &keys[i], ready) == 1);
    errno = 0;
    CHECK(poll(p, 2, 100) == -1 && errno == EAGAIN);
    fds[0] = ends[0];
    uint64_t pipe_keys[8];
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &pipe_keys[i], ready) == 1);
    CHECK(stafeto_watch_start(fds, events, 1, &key, ready) == -EAGAIN);
    for (unsigned i = 0; i < 8; i++) {
        CHECK(stafeto_watch_keyed(ends[0], pipe_keys[i], 1, 0, ready, 1) == 0);
        CHECK(stafeto_watch_keyed(tty, keys[i], 1, 0, ready, 1) == 0);
    }
    CHECK(pthread_create(&worker, NULL, blocking_wait, p) == 0);
    ns = (struct timespec){0, 2000000}; CHECK(nanosleep(&ns, NULL) == 0);
    CHECK(pthread_cancel(worker) == 0 && pthread_join(worker, &result) == 0 && result == PTHREAD_CANCELED);
    struct masked_wait masked = {p, 0};
    for (int variant = 0; variant < 2; variant++) {
        masked.select_call = variant; cleanup_mask_restored = 0;
        CHECK(pthread_create(&worker, NULL, masked_wait, &masked) == 0);
        CHECK(nanosleep(&ns, NULL) == 0);
        CHECK(pthread_cancel(worker) == 0 && pthread_join(worker, &result) == 0 && result == PTHREAD_CANCELED);
        CHECK(cleanup_mask_restored == 1);
    }

    fds[0] = ends[0];
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &pipe_keys[i], ready) == 1);
    fds[0] = tty;
    for (unsigned i = 0; i < 8; i++) CHECK(stafeto_watch_start(fds, events, 1, &keys[i], ready) == 1);
    for (unsigned i = 0; i < 8; i++) {
        CHECK(stafeto_watch_keyed(ends[0], pipe_keys[i], 1, 0, ready, 1) == 0);
        CHECK(stafeto_watch_keyed(tty, keys[i], 1, 0, ready, 1) == 0);
    }
    raw.c_cc[VTIME] = 0;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    CHECK(poll(p, 2, 0) == 1 && p[1].revents == POLLIN);
    CHECK(tcsetattr(tty, TCSANOW, &old) == 0);
    CHECK(close(tty) == 0 && close(ends[0]) == 0 && close(ends[1]) == 0);
    int sync[2];
    CHECK(pipe(ends) == 0 && pipe(sync) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        if (close(ends[1]) != 0 || close(sync[0]) != 0 || write(sync[1], "s", 1) != 1) _exit(31);
        struct pollfd waiting = {ends[0], POLLIN, 0};
        if (poll(&waiting, 1, 1000) != 1 || waiting.revents != POLLIN) _exit(32);
        if (read(ends[0], &byte, 1) != 1 || byte != 'c') _exit(33);
        _exit(0);
    }
    CHECK(close(ends[0]) == 0 && close(sync[1]) == 0);
    CHECK(read(sync[0], &byte, 1) == 1 && byte == 's');
    ns = (struct timespec){0, 10000000}; CHECK(nanosleep(&ns, NULL) == 0);
    CHECK(kill(child, SIGSTOP) == 0);
    int status;
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    CHECK(kill(child, SIGCONT) == 0 && write(ends[1], "c", 1) == 1);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(ends[1]) == 0 && close(sync[0]) == 0);
    return 0;
}



static void *lifecycle_wait(void *arg) {
    return (void *)(intptr_t)poll(arg, 3, -1);
}
static int watch_capacity(int readfd, int tty, unsigned limit) {
    uint32_t fds[1], events[1] = {IN}, ready[1];
    uint64_t pipekeys[8], ttykeys[8];
    fds[0] = (uint32_t)readfd;
    for (unsigned i = 0; i < limit; i++) CHECK(stafeto_watch_start(fds, events, 1, &pipekeys[i], ready) == 1);
    fds[0] = (uint32_t)tty;
    for (unsigned i = 0; i < limit; i++) CHECK(stafeto_watch_start(fds, events, 1, &ttykeys[i], ready) == 1);
    for (unsigned i = 0; i < limit; i++) {
        CHECK(stafeto_watch_keyed(readfd, pipekeys[i], 1, 0, ready, 1) == 0);
        CHECK(stafeto_watch_keyed(tty, ttykeys[i], 1, 0, ready, 1) == 0);
    }
    return 0;
}
static int lifecycle_start(void) {
    int keep[2], held[2], tty = open("/dev/console", O_RDWR | O_NOCTTY);
    CHECK(tty >= 0 && pipe(keep) == 0 && pipe(held) == 0);
    struct termios raw;
    CHECK(tcgetattr(tty, &raw) == 0);
    raw.c_lflag &= ~ICANON; raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 1;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    struct pollfd pending[3] = {{keep[0], POLLIN, 0}, {held[0], POLLIN, 0}, {tty, POLLIN, 0}};
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, lifecycle_wait, pending) == 0);
    struct timespec delay = {0, 10000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    CHECK(close(held[0]) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(watch_capacity(keep[0], tty, 7));
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    char a[20], b[20], c[20], d[20];
    CHECK(snprintf(a, sizeof a, "%d", keep[0]) > 0 && snprintf(b, sizeof b, "%d", keep[1]) > 0);
    CHECK(snprintf(c, sizeof c, "%d", held[1]) > 0 && snprintf(d, sizeof d, "%d", tty) > 0);
    char *next[] = {"posix-poll", "lifecycle-resume", a, b, c, d, NULL}, *env[] = {NULL};
    execve("/bin/posix-poll", next, env);
    CHECK(0);
    return 0;
}
static int lifecycle_resume(char **argv) {
    int readfd = atoi(argv[2]), writefd = atoi(argv[3]), heldwrite = atoi(argv[4]), tty = atoi(argv[5]);
    CHECK(watch_capacity(readfd, tty, 8) == 0);
    struct pollfd closed_reader = {heldwrite, 0, 0};
    CHECK(poll(&closed_reader, 1, 0) == 1 && closed_reader.revents == POLLERR);
    struct termios raw;
    CHECK(tcgetattr(tty, &raw) == 0);
    raw.c_lflag |= ICANON; raw.c_cc[VMIN] = 1; raw.c_cc[VTIME] = 0;
    CHECK(tcsetattr(tty, TCSANOW, &raw) == 0);
    CHECK(close(readfd) == 0 && close(writefd) == 0 && close(heldwrite) == 0 && close(tty) == 0);
    printf("posix-poll: exec/fork watch cleanup ok\n");
    return 0;
}

/* The pipe service ends while a poll watches one of its descriptors: the poll returns
   with POLLERR (it does not panic, it does not fail), and so does the next one. */
static void *gone_wait(void *arg) {
    struct pollfd *item = arg;
    return (void *)(intptr_t)poll(item, 1, 5000);
}
static int server_gone(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct pollfd item = {ends[0], POLLIN, 0};
    pthread_t waiter;
    CHECK(pthread_create(&waiter, NULL, gone_wait, &item) == 0);
    struct timespec delay = {0, 100000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    /* Another process ends the service. */
    pid_t killer = fork();
    CHECK(killer >= 0);
    if (killer == 0) _exit(stafeto_watch_kill_pipe(ends[0]) == 0 ? 0 : 1);
    int status;
    CHECK(waitpid(killer, &status, 0) == killer && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    void *outcome;
    CHECK(pthread_join(waiter, &outcome) == 0);
    CHECK((intptr_t)outcome == 1 && (item.revents & POLLERR) != 0);
    struct pollfd again = {ends[0], POLLIN, 0};
    CHECK(poll(&again, 1, 0) == 1 && (again.revents & POLLERR) != 0);
    /* select reports both bits of an error, and a read fails with EIO. */
    fd_set reads, writes;
    FD_ZERO(&reads); FD_ZERO(&writes);
    FD_SET(ends[0], &reads); FD_SET(ends[1], &writes);
    struct timeval none = {0, 0};
    int top = (ends[0] > ends[1] ? ends[0] : ends[1]) + 1;
    CHECK(select(top, &reads, &writes, NULL, &none) == 2);
    CHECK(FD_ISSET(ends[0], &reads) && FD_ISSET(ends[1], &writes));
    char byte;
    errno = 0;
    CHECK(read(ends[0], &byte, 1) == -1 && errno == EIO);
    printf("posix-poll: watch cleanups left to exit: %d\n", (int)stafeto_poll_leaks());
    printf("posix-poll: server gone reports POLLERR, no panic\n");
    return 0;
}

/* A timed wait with nothing ready sleeps once: the timer ends it. The timer of a wait is made with
 * a labelled copy of the channel, whose drop left a CLIENT_GONE that the first sleep took (#884):
 * a wasted turn that made a lost wakeup look like a timeout. */
static int first_timed_wait(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct pollfd item = {ends[0], POLLIN, 0};
    uint64_t before = stafeto_poll_sleeps();
    CHECK(poll(&item, 1, 30) == 0);
    uint64_t polled = stafeto_poll_sleeps() - before;
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(ends[0], &reads);
    struct timeval timeout = {0, 30000};
    before = stafeto_poll_sleeps();
    CHECK(select(ends[0] + 1, &reads, NULL, NULL, &timeout) == 0);
    uint64_t selected = stafeto_poll_sleeps() - before;
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = ends[0]}, out;
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, ends[0], &ev) == 0);
    before = stafeto_poll_sleeps();
    CHECK(epoll_wait(ep, &out, 1, 30) == 0);
    uint64_t waited = stafeto_poll_sleeps() - before;
    /* A notice that is pending before the timed wait is a hint that wakes the first sleep (the loop
     * looks again and sleeps on): exactly two sleeps, the notice's and the timer's, and the poll
     * takes its whole time: with the timer never firing, the notice would end the only sleep and the
     * poll would return early. The thread's own timer leaves no notice of a session behind it
     * (#894), so none is taken or left over. */
    CHECK(stafeto_poll_post() == 0);
    struct timespec began, ended;
    before = stafeto_poll_sleeps();
    clock_gettime(CLOCK_MONOTONIC, &began);
    CHECK(poll(&item, 1, 30) == 0);
    clock_gettime(CLOCK_MONOTONIC, &ended);
    uint64_t posted = stafeto_poll_sleeps() - before;
    long took_ms = (ended.tv_sec - began.tv_sec) * 1000L + (ended.tv_nsec - began.tv_nsec) / 1000000L;
    CHECK(close(ep) == 0 && close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: sleeps of a timed wait with a notice pending first: %d, %ld ms\n", (int)posted, took_ms);
    CHECK(posted == 2 && took_ms >= 30);
    printf("posix-poll: sleeps of a timed wait with nothing ready: poll %d, select %d, epoll_wait %d\n", (int)polled,
           (int)selected, (int)waited);
    CHECK(polled == 1 && selected == 1 && waited <= 1);
    printf("posix-poll: a timed wait with nothing ready sleeps once\n");
    return 0;
}


/* A timed wait arms its timeout on the thread's own timer (#894): no labelled copy of the channel
 * and no timer made for the wait. The thread has that timer (every thread of the layer does: a
 * wait without it ends with EINVAL), and a change of its level allows one new timer. */
static int own_timer_of_a_timed_wait(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct pollfd item = {ends[0], POLLIN, 0};
    CHECK(stafeto_poll_has_timer() == 1);
    CHECK(poll(&item, 1, 5) == 0);
    uint64_t before = stafeto_poll_timer_creates();
    CHECK(poll(&item, 1, 10) == 0);
    fd_set reads;
    FD_ZERO(&reads);
    FD_SET(ends[0], &reads);
    struct timeval timeout = {0, 10000};
    CHECK(select(ends[0] + 1, &reads, NULL, NULL, &timeout) == 0);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = ends[0]}, out;
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, ends[0], &ev) == 0);
    CHECK(epoll_wait(ep, &out, 1, 10) == 0);
    CHECK(poll(&item, 1, 10) == 0);
    uint64_t made = stafeto_poll_timer_creates() - before;
    printf("posix-poll: timers made by five timed waits: %d\n", (int)made);
    CHECK(made == 0);
    /* A level change makes the timer again at the next wait with a deadline: one for the change. */
    CHECK(stafeto_poll_level(29) == 0);
    before = stafeto_poll_timer_creates();
    for (int i = 0; i < 4; i++) CHECK(poll(&item, 1, 5) == 0);
    made = stafeto_poll_timer_creates() - before;
    printf("posix-poll: timers made by four timed waits after a level change: %d\n", (int)made);
    CHECK(made <= 1);
    CHECK(stafeto_poll_level(30) == 0);
    CHECK(close(ep) == 0 && close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: a timed wait makes no timer of its own\n");
    return 0;
}

static void *thread_with_a_timer(void *arg) {
    int *ends = arg;
    struct pollfd item = {ends[0], POLLIN, 0};
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int has = stafeto_poll_has_timer();
    int polled = poll(&item, 1, 30);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000L + (b.tv_nsec - a.tv_nsec) / 1000000L;
    return (void *)(intptr_t)(has == 1 && polled == 0 && ms >= 29 ? 1 : 0);
}

/* No thread of the layer lacks its timer: a thread made by pthread_create has one and its timed
 * poll ends by it, after its time (a wait that found none would end with EINVAL at once). */
static int every_thread_has_a_timer(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    pthread_t thread;
    void *result = NULL;
    CHECK(pthread_create(&thread, NULL, thread_with_a_timer, ends) == 0);
    CHECK(pthread_join(thread, &result) == 0);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    CHECK((intptr_t)result == 1);
    printf("posix-poll: a thread made by pthread_create has its timer, and its timed poll waits its time\n");
    return 0;
}

/* A handler that runs in a timed wait and changes the level of the thread replaces the thread's
 * timer (the number the wait armed is closed): the wait ends with EINTR, cancels no timer it does
 * not hold, and the next timed wait runs on the new timer and takes its time. */
static volatile int handler_replaced;
static void replace_in_handler(int sig) {
    (void)sig;
    handler_replaced = stafeto_poll_replace_timer() == 0;
}
static void *signal_later(void *arg) {
    pthread_t target = *(pthread_t *)arg;
    struct timespec delay = {0, 30000000L};
    nanosleep(&delay, NULL);
    pthread_kill(target, SIGUSR1);
    return NULL;
}
static int handler_replaces_the_timer(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    struct pollfd item = {ends[0], POLLIN, 0};
    struct sigaction act;
    memset(&act, 0, sizeof act);
    act.sa_handler = replace_in_handler;
    CHECK(sigaction(SIGUSR1, &act, NULL) == 0);
    pthread_t self = pthread_self(), helper;
    handler_replaced = 0;
    CHECK(pthread_create(&helper, NULL, signal_later, &self) == 0);
    int interrupted = poll(&item, 1, 2000);
    int error = errno;
    CHECK(pthread_join(helper, NULL) == 0);
    CHECK(interrupted == -1 && error == EINTR && handler_replaced == 1);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    uint64_t before = stafeto_poll_sleeps();
    CHECK(poll(&item, 1, 40) == 0);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000L + (b.tv_nsec - a.tv_nsec) / 1000000L;
    uint64_t slept = stafeto_poll_sleeps() - before;
    printf("posix-poll: after the handler replaced the timer: poll %ld ms, %d sleeps\n", ms, (int)slept);
    CHECK(ms >= 39 && ms < 1500 && slept <= 2);
    CHECK(stafeto_poll_level(30) == 0);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: a handler that replaces the timer of a wait leaves the next timed wait whole\n");
    return 0;
}

/* A client hands the pipe service pages it cannot read without a fault (an untouched lazy
 * object, an object of the wrong size, a handle that cannot map): the service refuses each and
 * keeps answering on the pipe, which holds the byte of the one page it accepts. */
static int pages_the_service_cannot_read(void) {
    int ends[2];
    CHECK(pipe(ends) == 0);
    char byte;
    for (uint32_t kind = 0; kind <= 9; kind++) {
        int row = stafeto_pipe_page(ends[1], kind);
        if (row != 0) printf("posix-poll: page kind %u answers %d\n", kind, row);
        CHECK(row == 0);
        /* Kinds 4 and 5 are accepted and leave one byte; every other leaves none. */
        struct pollfd item = {ends[0], POLLIN, 0};
        int held = (kind == 4 || kind == 5);
        CHECK(poll(&item, 1, 0) == held);
        if (held) CHECK(read(ends[0], &byte, 1) == 1);
        CHECK(write(ends[1], "y", 1) == 1 && read(ends[0], &byte, 1) == 1 && byte == 'y');
    }
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: pages the service cannot read are refused, the service answers\n");
    return 0;
}

static void *block_write_page(void *arg) {
    static char page[4096];
    return (void *)(intptr_t)write(*(int *)arg, page, sizeof page);
}

/* A pipe is writable when a write of PIPE_BUF bytes goes whole: with one byte held poll,
 * select and epoll (level and edge) say no, a loop that polls and writes never meets EAGAIN
 * after a yes, and the byte read brings the answer yes and wakes a blocked writer. */
static int writable_means_a_whole_page(void) {
    static char page[4096];
    int ends[2];
    CHECK(pipe(ends) == 0 && fcntl(ends[1], F_SETFL, O_NONBLOCK) == 0);
    CHECK(write(ends[1], "x", 1) == 1);
    int ep = epoll_create1(0), edge = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.fd = ends[1]}, out;
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, ends[1], &ev) == 0);
    ev.events = EPOLLOUT | EPOLLET;
    CHECK(edge >= 0 && epoll_ctl(edge, EPOLL_CTL_ADD, ends[1], &ev) == 0);
    int turns = 0, spins = 0;
    for (; turns < 50; turns++) {
        struct pollfd item = {ends[1], POLLOUT, 0};
        if (poll(&item, 1, 0) != 0) {
            errno = 0;
            if (write(ends[1], page, sizeof page) < 0 && errno == EAGAIN) spins++;
        }
    }
    printf("posix-poll: polling a pipe with one byte held: %d turns, %d spins\n", turns, spins);
    CHECK(spins == 0);
    fd_set writes;
    struct timeval none = {0, 0};
    FD_ZERO(&writes); FD_SET(ends[1], &writes);
    CHECK(select(ends[1] + 1, NULL, &writes, NULL, &none) == 0);
    CHECK(epoll_wait(ep, &out, 1, 0) == 0);
    CHECK(epoll_wait(edge, &out, 1, 0) == 0);
    errno = 0;
    CHECK(write(ends[1], page, sizeof page) == -1 && errno == EAGAIN);
    char byte;
    CHECK(read(ends[0], &byte, 1) == 1);
    struct pollfd item = {ends[1], POLLOUT, 0};
    CHECK(poll(&item, 1, 0) == 1 && (item.revents & POLLOUT) != 0);
    FD_ZERO(&writes); FD_SET(ends[1], &writes);
    CHECK(select(ends[1] + 1, NULL, &writes, NULL, &none) == 1);
    CHECK(epoll_wait(ep, &out, 1, 0) == 1 && (out.events & EPOLLOUT) != 0);
    CHECK(epoll_wait(edge, &out, 1, 100) == 1 && (out.events & EPOLLOUT) != 0);
    CHECK(write(ends[1], page, sizeof page) == (ssize_t)sizeof page);
    CHECK(close(ep) == 0 && close(edge) == 0 && close(ends[0]) == 0 && close(ends[1]) == 0);
    /* A blocked writer of a whole page wakes when the reader takes the one byte. */
    CHECK(pipe(ends) == 0 && write(ends[1], "x", 1) == 1);
    pthread_t writer;
    CHECK(pthread_create(&writer, NULL, block_write_page, &ends[1]) == 0);
    struct timespec delay = {0, 100000000};
    CHECK(nanosleep(&delay, NULL) == 0);
    CHECK(read(ends[0], &byte, 1) == 1);
    void *outcome;
    CHECK(pthread_join(writer, &outcome) == 0 && (intptr_t)outcome == (intptr_t)sizeof page);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0);
    printf("posix-poll: a pipe is writable when a whole page is free\n");
    return 0;
}

int main(int argc, char **argv) {
    /* A file-loaded image supplies the region map required by fork. */
    if (argc == 1) {
        char *next[] = {"posix-poll", "loaded", NULL}, *env[] = {NULL};
        execve("/bin/posix-poll", next, env);
        CHECK(0);
    }
    if (argc == 2) return lifecycle_start();
    CHECK(argc == 6 && lifecycle_resume(argv) == 0);
    CHECK(lower_writer_ready() == 0);
    CHECK(channel_stays_empty() == 0);
    CHECK(own_timer_of_a_timed_wait() == 0);
    CHECK(first_timed_wait() == 0);
    CHECK(every_thread_has_a_timer() == 0);
    CHECK(handler_replaces_the_timer() == 0);
    int result = frontends();
    if (result != 0) return result;
    result = service_watches();
    if (result != 0) return result;
    result = wide_sets();
    if (result != 0) return result;
    result = tty_distinct_watches();
    if (result != 0) return result;
    int ends[2], tty = open("/dev/console", O_RDWR | O_NOCTTY);
    CHECK(tty >= 0 && pipe(ends) == 0);
    /* Cover the services' 250 ms heartbeat, including init reply and rearm. */
    struct timespec heartbeat = { .tv_sec = 0, .tv_nsec = 300000000 };
    CHECK(nanosleep(&heartbeat, NULL) == 0);
    CHECK(stafeto_watch_stats(ends[0], tty) == 0);
    CHECK(close(ends[0]) == 0 && close(ends[1]) == 0 && close(tty) == 0);
    stafeto_watch_close_channel();
    CHECK(pages_the_service_cannot_read() == 0);
    CHECK(writable_means_a_whole_page() == 0);
    CHECK(server_gone() == 0);
    printf("posix-poll: ok\n");
    fflush(stdout);
    return 0;
}
