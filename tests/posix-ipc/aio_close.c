/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* aio and the number of a descriptor that changes hands (#1882): the requests
 * queued on a number do not reach the file that gets the number next, and the
 * one that runs ends on its own file. Included by ipc.c. */

#define AIO_BIG (1024 * 1024)

static int aio_wait_end(struct aiocb *cb) {
    for (int i = 0; i < 3000 && aio_error(cb) == EINPROGRESS; i++)
        pause_ms(1);
    return aio_error(cb);
}

/* Fills the pipe whose write end is `fd`: the bytes it took. */
static long aio_fill(int fd) {
    char chunk[512];
    memset(chunk, '.', sizeof chunk);
    long total = 0;
    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    for (size_t size = sizeof chunk; size; size = size > 1 ? 1 : 0) {
        ssize_t n;
        while ((n = write(fd, chunk, size)) > 0)
            total += n;
    }
    fcntl(fd, F_SETFL, flags);
    return total;
}

static int aio_drain(int fd, long count) {
    char chunk[512];
    while (count > 0) {
        ssize_t n = read(fd, chunk, count < (long)sizeof chunk ? (size_t)count : sizeof chunk);
        if (n <= 0)
            return -1;
        count -= n;
    }
    return 0;
}

static off_t aio_size(int fd) {
    struct stat status;
    return fstat(fd, &status) == 0 ? status.st_size : -1;
}

/* Three writes of four bytes on the full pipe `p`: the first runs and blocks. */
static int aio_three(struct aiocb *w, int p[2], long *filled) {
    static char *data[3] = {"AAAA", "BBBB", "CCCC"};
    CHECK(pipe(p) == 0);
    *filled = aio_fill(p[1]);
    CHECK(*filled > 0);
    for (int i = 0; i < 3; i++) {
        memset(&w[i], 0, sizeof w[i]);
        w[i].aio_fildes = p[1];
        w[i].aio_buf = data[i];
        w[i].aio_nbytes = 4;
        CHECK(aio_write(&w[i]) == 0);
    }
    pause_ms(20);
    CHECK(aio_error(&w[0]) == EINPROGRESS);
    return 0;
}

/* The pipe is read empty: the running write ends in it and nothing holds its
 * write end any longer, and the two that waited were cancelled. */
static int aio_pipe_end(struct aiocb *w, int p[2], long filled) {
    CHECK(aio_drain(p[0], filled) == 0);
    CHECK(aio_wait_end(&w[0]) == 0 && aio_return(&w[0]) == 4);
    char got[8] = {0};
    CHECK(read(p[0], got, 4) == 4 && memcmp(got, "AAAA", 4) == 0);
    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(read(p[0], got, sizeof got) == 0);
    for (int i = 1; i < 3; i++)
        CHECK(aio_wait_end(&w[i]) == ECANCELED && aio_return(&w[i]) == -1);
    CHECK(close(p[0]) == 0);
    return 0;
}

static int aio_victim(void) {
    int fd = open("/tmp/aio-victim", O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0 && write(fd, "keep", 4) != 4)
        return -1;
    return fd;
}

static int aio_victim_kept(int fd) {
    char got[32] = {0};
    ssize_t n = pread(fd, got, sizeof got, 0);
    if (n != 4 || memcmp(got, "keep", 4)) {
        printf("posix-ipc: the file that got the number has %zd bytes: %.12s\n", n, got);
        fflush(stdout);
        return 0;
    }
    return 1;
}

static int aio_close_pipe(void) {
    struct aiocb w[3];
    int p[2];
    long filled;
    CHECK(aio_three(w, p, &filled) == 0);
    int number = p[1];
    CHECK(close(number) == 0);
    int first = aio_error(&w[1]), second = aio_error(&w[2]);
    int victim = aio_victim();
    CHECK(victim == number);
    CHECK(aio_drain(p[0], filled) == 0);
    for (int i = 0; i < 3; i++)
        CHECK(aio_wait_end(&w[i]) != EINPROGRESS);
    CHECK(aio_victim_kept(victim));
    CHECK(first == ECANCELED && second == ECANCELED);
    CHECK(aio_error(&w[0]) == 0 && aio_return(&w[0]) == 4);
    char got[8] = {0};
    CHECK(read(p[0], got, 4) == 4 && memcmp(got, "AAAA", 4) == 0);
    CHECK(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(read(p[0], got, sizeof got) == 0);
    CHECK(close(p[0]) == 0 && close(victim) == 0);
    return 0;
}

/* dup2 and dup3 onto the number do the same before it changes hands. */
static int aio_close_dup(void) {
    for (int three = 0; three < 2; three++) {
        struct aiocb w[3];
        int p[2];
        long filled;
        int victim = aio_victim();
        CHECK(victim >= 0);
        CHECK(aio_three(w, p, &filled) == 0);
        /* A call that changes nothing leaves the queue. */
        CHECK(dup2(p[1], p[1]) == p[1] && dup2(-1, p[1]) == -1);
        CHECK(aio_error(&w[1]) == EINPROGRESS);
        CHECK((three ? dup3(victim, p[1], O_CLOEXEC) : dup2(victim, p[1])) == p[1]);
        CHECK(aio_pipe_end(w, p, filled) == 0);
        CHECK(aio_victim_kept(victim));
        CHECK(close(p[1]) == 0 && close(victim) == 0);
    }
    return 0;
}

/* A regular file: close waits for the request that runs, which is over when
 * the call returns. */
static int aio_close_file(void) {
    char *big = mmap(NULL, AIO_BIG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(big != MAP_FAILED);
    memset(big, 'x', AIO_BIG);
    int fd = open("/tmp/aio-big", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct aiocb w[2];
    memset(w, 0, sizeof w);
    w[0].aio_fildes = w[1].aio_fildes = fd;
    w[0].aio_buf = big;
    w[0].aio_nbytes = AIO_BIG;
    w[1].aio_buf = "BBBB";
    w[1].aio_nbytes = 4;
    CHECK(aio_write(&w[0]) == 0 && aio_write(&w[1]) == 0);
    while (aio_size(fd) == 0)
        sched_yield();
    CHECK(close(fd) == 0);
    int running = aio_error(&w[0]);
    int victim = aio_victim();
    CHECK(victim == fd);
    CHECK(aio_wait_end(&w[0]) == 0 && aio_return(&w[0]) == AIO_BIG);
    CHECK(aio_wait_end(&w[1]) == ECANCELED || aio_error(&w[1]) == 0);
    CHECK(aio_victim_kept(victim));
    CHECK(running == 0);
    CHECK(close(victim) == 0 && unlink("/tmp/aio-big") == 0 && munmap(big, AIO_BIG) == 0);
    return 0;
}

static volatile sig_atomic_t aio_handler_fd, aio_handler_result, aio_handler_behind;
/* A request behind the running one, looked at while the handler still runs. */
static const struct aiocb *volatile aio_handler_watch;
static void aio_on_signal(int signal) {
    (void)signal;
    aio_handler_result = close(aio_handler_fd);
    if (aio_handler_watch)
        aio_handler_behind = aio_error(aio_handler_watch);
}

/* close in a handler takes no lock: the requests behind the running one are
 * cancelled by the thread of the queue, after that one has ended. */
static int aio_close_handler(void) {
    struct aiocb w[3];
    int p[2];
    long filled;
    CHECK(aio_three(w, p, &filled) == 0);
    struct sigaction action, before;
    memset(&action, 0, sizeof action);
    action.sa_handler = aio_on_signal;
    CHECK(sigaction(SIGUSR1, &action, &before) == 0);
    int number = p[1];
    aio_handler_fd = number;
    aio_handler_result = -2;
    aio_handler_watch = &w[1];
    CHECK(raise(SIGUSR1) == 0 && aio_handler_result == 0);
    aio_handler_watch = NULL;
    CHECK(sigaction(SIGUSR1, &before, NULL) == 0);
    /* The handler took no lock: the request behind was left for a later call. */
    CHECK(aio_handler_behind == EINPROGRESS);
    int victim = aio_victim();
    CHECK(victim == number);
    CHECK(aio_pipe_end(w, p, filled) == 0);
    CHECK(aio_victim_kept(victim));
    CHECK(close(victim) == 0);
    return 0;
}

/* The duplicate of a running request is not the child's: the pipe reaches its
 * end while the child of a fork lives. */
static int aio_close_fork(void) {
    struct aiocb w[3];
    int p[2], ready[2], go[2];
    long filled;
    CHECK(aio_three(w, p, &filled) == 0);
    CHECK(pipe(ready) == 0 && pipe(go) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        char byte = 0;
        close(go[1]);
        if (close(p[0]) || close(p[1]) || write(ready[1], "r", 1) != 1)
            _exit(1);
        _exit(read(go[0], &byte, 1) == 0 ? 0 : 2);
    }
    char byte = 0;
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(close(p[1]) == 0);
    CHECK(aio_pipe_end(w, p, filled) == 0);
    CHECK(close(go[1]) == 0);
    CHECK(wait_ok(pid));
    CHECK(close(go[0]) == 0 && close(ready[0]) == 0 && close(ready[1]) == 0);
    return 0;
}

/* With no number free for a duplicate the request ends with EMFILE and never
 * runs on the number. */
static int aio_close_no_number(void) {
    struct rlimit before, few;
    CHECK(getrlimit(RLIMIT_NOFILE, &before) == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    long filled = aio_fill(p[1]);
    few = before;
    few.rlim_cur = 32;
    CHECK(setrlimit(RLIMIT_NOFILE, &few) == 0);
    int taken[32], count = 0;
    while (count < 32 && (taken[count] = dup(p[0])) >= 0)
        count++;
    CHECK(count > 0 && errno == EMFILE);
    struct aiocb cb;
    memset(&cb, 0, sizeof cb);
    cb.aio_fildes = p[1];
    cb.aio_buf = "AAAA";
    cb.aio_nbytes = 4;
    CHECK(aio_write(&cb) == 0);
    CHECK(aio_wait_end(&cb) == EMFILE && aio_return(&cb) == -1);
    while (count > 0)
        CHECK(close(taken[--count]) == 0);
    CHECK(setrlimit(RLIMIT_NOFILE, &before) == 0);
    CHECK(aio_drain(p[0], filled) == 0);
    CHECK(close(p[0]) == 0 && close(p[1]) == 0);
    return 0;
}

/* After a close in a handler the requests behind one that waits on a pipe still
 * end: the next call that may take the lock of the lanes cancels them. */
static int aio_close_stale(void) {
    struct aiocb w[3];
    int p[2];
    long filled;
    CHECK(aio_three(w, p, &filled) == 0);
    struct sigaction action, before;
    memset(&action, 0, sizeof action);
    action.sa_handler = aio_on_signal;
    CHECK(sigaction(SIGUSR1, &action, &before) == 0);
    aio_handler_fd = p[1];
    aio_handler_result = -2;
    CHECK(raise(SIGUSR1) == 0 && aio_handler_result == 0);
    CHECK(sigaction(SIGUSR1, &before, NULL) == 0);
    const struct aiocb *last = &w[2];
    struct timespec limit = {2, 0};
    CHECK(aio_suspend(&last, 1, &limit) == 0);
    CHECK(aio_error(&w[1]) == ECANCELED && aio_error(&w[2]) == ECANCELED);
    CHECK(aio_error(&w[0]) == EINPROGRESS);
    CHECK(aio_pipe_end(w, p, filled) == 0);
    return 0;
}

/* A close in a handler of a file with a large write under way waits for it:
 * the file that gets the number next stays as it was. */
static int aio_close_file_handler(void) {
    char *big = mmap(NULL, AIO_BIG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(big != MAP_FAILED);
    memset(big, 'x', AIO_BIG);
    struct sigaction action, before;
    memset(&action, 0, sizeof action);
    action.sa_handler = aio_on_signal;
    CHECK(sigaction(SIGUSR1, &action, &before) == 0);
    int fd = open("/tmp/aio-big", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct aiocb w[2];
    memset(w, 0, sizeof w);
    w[0].aio_fildes = w[1].aio_fildes = fd;
    w[0].aio_buf = big;
    w[0].aio_nbytes = AIO_BIG;
    w[1].aio_buf = "BBBB";
    w[1].aio_nbytes = 4;
    CHECK(aio_write(&w[0]) == 0 && aio_write(&w[1]) == 0);
    while (aio_size(fd) == 0)
        sched_yield();
    aio_handler_fd = fd;
    aio_handler_result = -2;
    CHECK(raise(SIGUSR1) == 0 && aio_handler_result == 0);
    int victim = aio_victim();
    CHECK(victim == fd);
    CHECK(aio_wait_end(&w[0]) == 0 && aio_return(&w[0]) == AIO_BIG);
    CHECK(aio_wait_end(&w[1]) == ECANCELED || aio_error(&w[1]) == 0);
    CHECK(aio_victim_kept(victim));
    CHECK(sigaction(SIGUSR1, &before, NULL) == 0);
    CHECK(close(victim) == 0 && unlink("/tmp/aio-big") == 0 && munmap(big, AIO_BIG) == 0);
    return 0;
}

/* Which numbers below 512 are open. */
static void aio_open_numbers(char *open_at) {
    for (int n = 0; n < 512; n++)
        open_at[n] = fcntl(n, F_GETFD) >= 0;
}

/* The duplicate a running request works on is out of the program's way: no
 * number below 512 is taken, also with the number 0 free. */
static int aio_close_high(void) {
    struct rlimit limit;
    CHECK(getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur > 520);
    for (int without_input = 0; without_input < 2; without_input++) {
        int p[2], saved = -1;
        CHECK(pipe(p) == 0);
        long filled = aio_fill(p[1]);
        if (without_input) {
            saved = fcntl(0, F_DUPFD, 100);
            CHECK(saved >= 100 && close(0) == 0);
        }
        char before[512], during[512];
        aio_open_numbers(before);
        struct aiocb cb;
        memset(&cb, 0, sizeof cb);
        cb.aio_fildes = p[1];
        cb.aio_buf = "AAAA";
        cb.aio_nbytes = 4;
        CHECK(aio_write(&cb) == 0);
        pause_ms(20);
        CHECK(aio_error(&cb) == EINPROGRESS);
        aio_open_numbers(during);
        if (without_input)
            CHECK(dup2(saved, 0) == 0 && close(saved) == 0);
        CHECK(aio_drain(p[0], filled) == 0);
        CHECK(aio_wait_end(&cb) == 0 && aio_return(&cb) == 4);
        CHECK(close(p[0]) == 0 && close(p[1]) == 0);
        CHECK(memcmp(before, during, sizeof before) == 0);
    }
    return 0;
}

static volatile int aio_notice_closed = -2;
static void aio_notice_close(union sigval value) {
    aio_notice_closed = close(value.sival_int);
}

/* A notice may close the descriptor of its own request. */
static int aio_close_in_notice(void) {
    int fd = open("/tmp/aio-notice", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct aiocb cb;
    memset(&cb, 0, sizeof cb);
    cb.aio_fildes = fd;
    cb.aio_buf = "AAAA";
    cb.aio_nbytes = 4;
    cb.aio_sigevent.sigev_notify = SIGEV_THREAD;
    cb.aio_sigevent.sigev_notify_function = aio_notice_close;
    cb.aio_sigevent.sigev_value.sival_int = fd;
    CHECK(aio_write(&cb) == 0 && aio_wait_end(&cb) == 0 && aio_return(&cb) == 4);
    for (int i = 0; i < 3000 && aio_notice_closed == -2; i++)
        pause_ms(1);
    CHECK(aio_notice_closed == 0);
    CHECK(unlink("/tmp/aio-notice") == 0 && unlink("/tmp/aio-victim") == 0);
    return 0;
}
