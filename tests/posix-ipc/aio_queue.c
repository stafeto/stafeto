/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The queues of aio and their notices (#1883). Included by ipc.c, after
 * aio_close.c. */

/* A read that waits for the peer holds back no write on the same descriptor:
 * the peer answers the write. */
static int aio_two_ways(void) {
    int s[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    char got[8] = {0}, answer[8] = {0};
    struct aiocb rd, wr;
    memset(&rd, 0, sizeof rd);
    memset(&wr, 0, sizeof wr);
    rd.aio_fildes = wr.aio_fildes = s[0];
    rd.aio_buf = answer;
    rd.aio_nbytes = 4;
    wr.aio_buf = "ping";
    wr.aio_nbytes = 4;
    CHECK(aio_read(&rd) == 0);
    pause_ms(20);
    CHECK(aio_write(&wr) == 0);
    struct pollfd peer = {.fd = s[1], .events = POLLIN};
    CHECK(poll(&peer, 1, 2000) == 1);
    CHECK(read(s[1], got, 4) == 4 && memcmp(got, "ping", 4) == 0);
    CHECK(write(s[1], "pong", 4) == 4);
    CHECK(aio_wait_end(&rd) == 0 && aio_return(&rd) == 4 && memcmp(answer, "pong", 4) == 0);
    CHECK(aio_wait_end(&wr) == 0 && aio_return(&wr) == 4);
    /* aio_cancel of the descriptor takes both queues. */
    struct aiocb second;
    memset(&second, 0, sizeof second);
    second.aio_fildes = s[0];
    second.aio_buf = got;
    second.aio_nbytes = 4;
    CHECK(aio_read(&rd) == 0 && aio_read(&second) == 0);
    pause_ms(20);
    CHECK(aio_cancel(s[0], NULL) == AIO_NOTCANCELED);
    CHECK(aio_error(&second) == ECANCELED && aio_error(&rd) == EINPROGRESS);
    CHECK(write(s[1], "done", 4) == 4);
    CHECK(aio_wait_end(&rd) == 0 && aio_return(&rd) == 4 && aio_return(&second) == -1);
    CHECK(close(s[0]) == 0 && close(s[1]) == 0);
    return 0;
}

#define AIO_VALUE 4242

/* A notice the system refuses for the moment (the queue of signals is full)
 * comes once there is room. */
static int aio_notice_again(void) {
    sigset_t set, before;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    CHECK(sigprocmask(SIG_BLOCK, &set, &before) == 0);
    union sigval value = {.sival_int = 1};
    int queued = 0;
    while (sigqueue(getpid(), SIGRTMIN, value) == 0)
        queued++;
    CHECK(queued > 0 && errno == EAGAIN);
    int fd = open("/tmp/aio-notice", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct aiocb cb;
    memset(&cb, 0, sizeof cb);
    cb.aio_fildes = fd;
    cb.aio_buf = "AAAA";
    cb.aio_nbytes = 4;
    cb.aio_sigevent.sigev_notify = SIGEV_SIGNAL;
    cb.aio_sigevent.sigev_signo = SIGRTMIN;
    cb.aio_sigevent.sigev_value.sival_int = AIO_VALUE;
    CHECK(aio_write(&cb) == 0 && aio_wait_end(&cb) == 0 && aio_return(&cb) == 4);
    pause_ms(50);
    int told = 0;
    siginfo_t info;
    struct timespec shortly = {0, 300000000};
    while (sigtimedwait(&set, &info, &shortly) == SIGRTMIN)
        told += info.si_value.sival_int == AIO_VALUE;
    CHECK(told == 1);
    CHECK(sigprocmask(SIG_SETMASK, &before, NULL) == 0);
    CHECK(close(fd) == 0 && unlink("/tmp/aio-notice") == 0);
    return 0;
}

static volatile sig_atomic_t aio_code, aio_carried, aio_sender;
static void aio_on_notice(int signal, siginfo_t *info, void *context) {
    (void)signal;
    (void)context;
    aio_code = info->si_code;
    aio_carried = info->si_value.sival_int;
    aio_sender = info->si_pid;
}

/* The signal of a notice has the code SI_ASYNCIO, in a handler and in a wait. */
static int aio_notice_code(void) {
    struct sigaction action, before;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = aio_on_notice;
    action.sa_flags = SA_SIGINFO;
    CHECK(sigaction(SIGRTMIN, &action, &before) == 0);
    int fd = open("/tmp/aio-notice", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct aiocb cb;
    memset(&cb, 0, sizeof cb);
    cb.aio_fildes = fd;
    cb.aio_buf = "AAAA";
    cb.aio_nbytes = 4;
    cb.aio_sigevent.sigev_notify = SIGEV_SIGNAL;
    cb.aio_sigevent.sigev_signo = SIGRTMIN;
    cb.aio_sigevent.sigev_value.sival_int = AIO_VALUE;
    aio_code = 0;
    CHECK(aio_write(&cb) == 0 && aio_wait_end(&cb) == 0 && aio_return(&cb) == 4);
    for (int i = 0; i < 3000 && aio_code == 0; i++)
        pause_ms(1);
    CHECK(aio_code == SI_ASYNCIO && aio_carried == AIO_VALUE && aio_sender == getpid());
    sigset_t set, mask;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    CHECK(sigprocmask(SIG_BLOCK, &set, &mask) == 0);
    CHECK(aio_write(&cb) == 0 && aio_wait_end(&cb) == 0 && aio_return(&cb) == 4);
    siginfo_t info;
    CHECK(sigwaitinfo(&set, &info) == SIGRTMIN);
    CHECK(info.si_code == SI_ASYNCIO && info.si_value.sival_int == AIO_VALUE && info.si_pid == getpid());
    CHECK(sigprocmask(SIG_SETMASK, &mask, NULL) == 0);
    CHECK(sigaction(SIGRTMIN, &before, NULL) == 0);
    CHECK(close(fd) == 0 && unlink("/tmp/aio-notice") == 0);
    return 0;
}
