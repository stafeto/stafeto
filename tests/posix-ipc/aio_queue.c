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

static volatile int aio_told;
static void aio_notice_mark(union sigval value) {
    aio_told += value.sival_int;
}

/* The attributes of a notice thread are the request's from the moment it is
 * made: the program may change them while the request runs. */
static int aio_notice_attributes(void) {
    pthread_attr_t attr;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0);
    CHECK(pthread_attr_setstacksize(&attr, 128 * 1024) == 0);
    int p[2];
    CHECK(pipe(p) == 0);
    long filled = aio_fill(p[1]);
    struct aiocb one, listed;
    memset(&one, 0, sizeof one);
    one.aio_fildes = p[1];
    one.aio_buf = "AAAA";
    one.aio_nbytes = 4;
    one.aio_lio_opcode = LIO_WRITE;
    one.aio_sigevent.sigev_notify = SIGEV_THREAD;
    one.aio_sigevent.sigev_notify_function = aio_notice_mark;
    one.aio_sigevent.sigev_notify_attributes = &attr;
    one.aio_sigevent.sigev_value.sival_int = 1;
    listed = one;
    listed.aio_sigevent.sigev_notify = SIGEV_NONE;
    struct sigevent whole = one.aio_sigevent;
    whole.sigev_value.sival_int = 100;
    struct aiocb *list[1] = {&listed};
    aio_told = 0;
    CHECK(aio_write(&one) == 0);
    CHECK(lio_listio(LIO_NOWAIT, list, 1, &whole) == 0);
    /* No thread can be made of the attributes as they are now. */
    CHECK(pthread_attr_setstacksize(&attr, (size_t)1 << 40) == 0);
    CHECK(aio_drain(p[0], filled + 8) == 0);
    CHECK(aio_wait_end(&one) == 0 && aio_wait_end(&listed) == 0);
    for (int i = 0; i < 3000 && aio_told != 101; i++)
        pause_ms(1);
    CHECK(aio_told == 101);
    CHECK(close(p[0]) == 0 && close(p[1]) == 0 && pthread_attr_destroy(&attr) == 0);
    return 0;
}

static struct aiocb aio_refused;
static volatile int aio_waiter_result;
static void *aio_waiter(void *arg) {
    (void)arg;
    const struct aiocb *list[1] = {&aio_refused};
    struct timespec limit = {2, 0};
    aio_waiter_result = aio_suspend(list, 1, &limit);
    return NULL;
}

/* A request lio_listio refuses ends as any other: a thread that waits for it
 * in aio_suspend wakes. */
static int aio_refused_wakes(void) {
    memset(&aio_refused, 0, sizeof aio_refused);
    aio_refused.aio_lio_opcode = 99;
    aio_waiter_result = -2;
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, aio_waiter, NULL) == 0);
    pause_ms(100);
    struct aiocb *list[1] = {&aio_refused};
    CHECK(lio_listio(LIO_NOWAIT, list, 1, NULL) == -1 && errno == EIO);
    CHECK(pthread_join(thread, NULL) == 0);
    CHECK(aio_waiter_result == 0 && aio_error(&aio_refused) == EINVAL);
    return 0;
}

#define AIO_HELD 40

/* Notices the system refuses hold no request back: with the signal blocked and
 * the queue of signals full, forty writes of one file end within a second, and
 * their notices come in order once there is room. */
static int aio_notice_holds_nothing(void) {
    sigset_t set, before;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    CHECK(sigprocmask(SIG_BLOCK, &set, &before) == 0);
    union sigval value = {.sival_int = 1};
    while (sigqueue(getpid(), SIGRTMIN, value) == 0)
        ;
    CHECK(errno == EAGAIN);
    int fd = open("/tmp/aio-notice", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    static struct aiocb w[AIO_HELD];
    struct timespec from, to;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &from) == 0);
    for (int i = 0; i < AIO_HELD; i++) {
        memset(&w[i], 0, sizeof w[i]);
        w[i].aio_fildes = fd;
        w[i].aio_buf = "A";
        w[i].aio_nbytes = 1;
        w[i].aio_offset = i;
        w[i].aio_sigevent.sigev_notify = SIGEV_SIGNAL;
        w[i].aio_sigevent.sigev_signo = SIGRTMIN;
        w[i].aio_sigevent.sigev_value.sival_int = AIO_VALUE + i;
        CHECK(aio_write(&w[i]) == 0);
    }
    for (int i = 0; i < AIO_HELD; i++)
        CHECK(aio_wait_end(&w[i]) == 0);
    CHECK(clock_gettime(CLOCK_MONOTONIC, &to) == 0);
    CHECK((to.tv_sec - from.tv_sec) * 1000 + (to.tv_nsec - from.tv_nsec) / 1000000 < 1000);
    int told = 0;
    siginfo_t info;
    struct timespec shortly = {0, 300000000};
    while (sigtimedwait(&set, &info, &shortly) == SIGRTMIN)
        if (info.si_value.sival_int != 1) {
            CHECK(info.si_value.sival_int == AIO_VALUE + told);
            told++;
        }
    CHECK(told == AIO_HELD);
    CHECK(sigprocmask(SIG_SETMASK, &before, NULL) == 0);
    CHECK(close(fd) == 0 && unlink("/tmp/aio-notice") == 0);
    return 0;
}
