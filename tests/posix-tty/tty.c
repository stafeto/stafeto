/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The probe of the terminal (5f) from C on relibc: the termios functions
 * reach the terminal service through the layer.
 *
 * Identity: isatty is 1 on the standard descriptors and 0 on a pipe and on
 * /dev/null, with ENOTTY; ttyname gives "/dev/console" and the errors of
 * ttyname_r are their numbers. Settings: tcgetattr gives what tcsetattr
 * wrote, in every field including the two speeds. Raw input: with ICANON
 * and ECHO off and VMIN 1 each byte typed comes at once, with no echo;
 * the restored settings bring the canonical read back. Queues: tcflush and
 * TCSAFLUSH drop the input typed and not read. Output: tcflow stops and
 * starts it and sends STOP and START, tcflush drops what the driver did
 * not take, tcdrain waits for the output to go. Names: /dev/console and
 * /dev/tty name the terminal, which fork carries to a child; stat says a
 * character device; the terminal functions give EINVAL, ENOTTY and EBADF
 * where POSIX does. Sessions: a process of a session with no controlling
 * terminal gets ENOTTY from tcgetpgrp and ENXIO from /dev/tty; a leader's
 * open takes the console, a member's and one with O_NOCTTY do not;
 * tcsetpgrp takes a group of the session and refuses another session's.
 *
 * The program has three roles: the launcher that init starts, which spawns
 * /bin/posix-tty as "run" (init's own process has no code to fork; a
 * process of the loader does) and waits for it; "run", which does the
 * checks above, forks, and spawns /bin/posix-tty as "spawned" with the
 * terminal as an inherited descriptor and as one a file action opened;
 * and "spawned", which finds both its descriptors a terminal.
 *
 * Every check says its line on the console; xtask posix-tty types the
 * input the probe asks for and reads the lines. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <poll.h>
#include <setjmp.h>
#include <spawn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <syslog.h>
#include <utmpx.h>

/* The numbers and structures relibc gives C are those of AArch64 Linux,
 * which the terminal service's proto_tty and the layer's posix-platform
 * hold with const assertions of their own. */
_Static_assert(sizeof(struct termios) == 60, "termios of Linux");
_Static_assert(offsetof(struct termios, c_cc) == 17, "c_cc");
_Static_assert(NCCS == 32, "NCCS");
_Static_assert(VINTR == 0 && VERASE == 2 && VEOF == 4 && VTIME == 5 && VMIN == 6, "c_cc");
_Static_assert(ICANON == 2 && ECHO == 010 && ISIG == 1 && ECHOCTL == 01000, "c_lflag");
_Static_assert(B9600 == 015 && B38400 == 017 && B115200 == 010002, "speeds");
_Static_assert(TCSANOW == 0 && TCSADRAIN == 1 && TCSAFLUSH == 2, "actions");
_Static_assert(TCIFLUSH == 0 && TCOFLUSH == 1 && TCIOFLUSH == 2, "queues");
_Static_assert(TCOOFF == 0 && TCOON == 1 && TCIOFF == 2 && TCION == 3, "flow");

static void say(const char *format, ...) {
    char line[160];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(line, sizeof line, format, args);
    va_end(args);
    if (n > 0) write(1, line, (size_t)n);
}

#define CHECK(cond) do { if (!(cond)) { \
    say("posix-tty: check failed at line %d: %s (errno %d)\n", __LINE__, #cond, errno); \
    return 20; } } while (0)

/* A write of the whole literal. */
#define PUT(fd, text) (write((fd), (text), sizeof(text) - 1) == (ssize_t)(sizeof(text) - 1))

/* The settings field by field: the struct's padding says nothing. */
static int same(const struct termios *a, const struct termios *b) {
    return a->c_iflag == b->c_iflag && a->c_oflag == b->c_oflag &&
           a->c_cflag == b->c_cflag && a->c_lflag == b->c_lflag &&
           memcmp(a->c_cc, b->c_cc, NCCS) == 0 &&
           cfgetispeed(a) == cfgetispeed(b) && cfgetospeed(a) == cfgetospeed(b);
}

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void pause_ms(long ms) {
    struct timespec t = {0, ms * 1000000};
    nanosleep(&t, NULL);
}

/* getlogin_r reads /var/run/utmpx by itself: the walk of the caller with
 * getutxent goes on from where it stood (#321), and the buffer sizes decide
 * ERANGE. The record of the terminal's line (console) names the user. */
static int getlogin_leaves_the_walk(void) {
    mkdir("/var", 0755);
    mkdir("/var/run", 0755);
    struct utmpx record[2];
    memset(record, 0, sizeof record);
    record[0].ut_type = USER_PROCESS;
    strcpy(record[0].ut_user, "bob");
    strcpy(record[0].ut_line, "elsewhere");
    record[1].ut_type = USER_PROCESS;
    strcpy(record[1].ut_user, "alice");
    strcpy(record[1].ut_line, "console");
    int file = open("/var/run/utmpx", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(file >= 0 && write(file, record, sizeof record) == (ssize_t)sizeof record);
    CHECK(close(file) == 0);
    setutxent();
    struct utmpx *first = getutxent();
    CHECK(first != NULL && strcmp(first->ut_user, "bob") == 0);
    char name[64];
    CHECK(getlogin_r(name, sizeof name) == 0 && strcmp(name, "alice") == 0);
    struct utmpx *second = getutxent();
    CHECK(second != NULL && strcmp(second->ut_user, "alice") == 0);
    char big[33], six[6], five[5], two[2];
    CHECK(getlogin_r(big, sizeof big) == 0 && strcmp(big, "alice") == 0);
    CHECK(getlogin_r(six, sizeof six) == 0 && strcmp(six, "alice") == 0);
    CHECK(getlogin_r(five, sizeof five) == ERANGE);
    CHECK(getlogin_r(two, sizeof two) == ERANGE);
    endutxent();
    CHECK(unlink("/var/run/utmpx") == 0);
    say("posix-tty: getlogin_r leaves the walk of getutxent where it stood ok\n");
    /* syslog (#322): with no journal file the message is lost, and the standard
     * error stays empty; LOG_PERROR shows it there; LOG_CONS sends it to the
     * console. */
    unlink("/var/log/messages");
    int saved = dup(2);
    int err = open("/tmp/syslog-err", O_RDWR | O_CREAT | O_TRUNC, 0644);
    CHECK(saved >= 0 && err >= 0 && dup2(err, 2) == 2);
    openlog("tty", LOG_PID, LOG_USER);
    syslog(LOG_ERR, "lost %d", 1);
    closelog();
    CHECK(lseek(err, 0, SEEK_END) == 0);
    openlog("tty", LOG_PERROR, LOG_USER);
    syslog(LOG_ERR, "shown %d", 2);
    closelog();
    char text[64];
    CHECK(lseek(err, 0, SEEK_SET) == 0);
    ssize_t got = read(err, text, sizeof text - 1);
    CHECK(got > 0);
    text[got] = 0;
    CHECK(strstr(text, "tty: shown 2") != NULL);
    /* LOG_CONS: the standard error is still the file, and stays empty (the
     * old library wrote to it); the line goes to the console. */
    CHECK(ftruncate(err, 0) == 0 && lseek(err, 0, SEEK_SET) == 0);
    openlog("tty", LOG_CONS, LOG_USER);
    syslog(LOG_ERR, "console-line %d", 3);
    closelog();
    CHECK(lseek(err, 0, SEEK_END) == 0);
    CHECK(dup2(saved, 2) == 2 && close(saved) == 0 && close(err) == 0);
    return 0;
}

/* Identity: isatty, ttyname, ttyname_r. */
static int identity(void) {
    int p[2];
    CHECK(pipe(p) == 0);
    CHECK(isatty(0) == 1 && isatty(1) == 1 && isatty(2) == 1);
    errno = 0;
    CHECK(isatty(p[0]) == 0 && errno == ENOTTY);
    errno = 0;
    CHECK(isatty(p[1]) == 0 && errno == ENOTTY);
    errno = 0;
    CHECK(isatty(99) == 0 && errno == EBADF);
    int null = open("/dev/null", O_RDWR);
    CHECK(null >= 0);
    errno = 0;
    CHECK(isatty(null) == 0 && errno == ENOTTY);
    CHECK(close(null) == 0);

    char *name = ttyname(0);
    CHECK(name != NULL && strcmp(name, "/dev/console") == 0);
    errno = 0;
    CHECK(ttyname(p[0]) == NULL && errno == ENOTTY);
    char buffer[16];
    CHECK(ttyname_r(1, buffer, sizeof buffer) == 0 && strcmp(buffer, "/dev/console") == 0);
    CHECK(ttyname_r(2, buffer, 13) == 0);
    CHECK(ttyname_r(0, buffer, 12) == ERANGE);
    CHECK(ttyname_r(0, buffer, 1) == ERANGE);
    CHECK(ttyname_r(p[0], buffer, sizeof buffer) == ENOTTY);
    CHECK(ttyname_r(99, buffer, sizeof buffer) == EBADF);
    CHECK(close(p[0]) == 0 && close(p[1]) == 0);
    say("posix-tty: identity ok\n");
    if (getlogin_leaves_the_walk() != 0) return 1;
    return 0;
}

static int ioctl_getattr(int fd, struct termios *out) {
    return ioctl(fd, TCGETS, out);
}

/* Both public paths retain classification-before-null and leave output alone
 * on refusal. Compare fields on success: padding is not an ABI value. */
static int getter_paths(int regular, int pipe_fd) {
    int (*getters[])(int, struct termios *) = { tcgetattr, ioctl_getattr };
    const int fds[] = { -1, 99, regular, pipe_fd, 0 };
    const int errors[] = { EBADF, EBADF, ENOTTY, ENOTTY, EFAULT };
    for (size_t g = 0; g < sizeof getters / sizeof getters[0]; g++) {
        for (size_t i = 0; i < sizeof fds / sizeof fds[0]; i++) {
            errno = 0;
            CHECK(getters[g](fds[i], NULL) == -1 && errno == errors[i]);
        }
        struct termios untouched, before;
        memset(&untouched, 0xa5, sizeof untouched);
        memcpy(&before, &untouched, sizeof before);
        errno = 0;
        CHECK(getters[g](regular, &untouched) == -1 && errno == ENOTTY);
        CHECK(memcmp(&untouched, &before, sizeof before) == 0);
        errno = 0;
        CHECK(getters[g](99, &untouched) == -1 && errno == EBADF);
        CHECK(memcmp(&untouched, &before, sizeof before) == 0);
    }
    struct termios direct, generic;
    CHECK(tcgetattr(0, &direct) == 0 && ioctl_getattr(0, &generic) == 0);
    CHECK(same(&direct, &generic) && direct.c_line == 0 && generic.c_line == 0);
    return 0;
}

/* The errors of the termios functions. */
static int errors(void) {
    struct termios t;
    int p[2];
    CHECK(pipe(p) == 0);
    int regular = open("/getter-paths-check", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(regular >= 0);
    int getter_result = getter_paths(regular, p[0]);
    CHECK(close(regular) == 0 && unlink("/getter-paths-check") == 0);
    if (getter_result) return getter_result;
    CHECK(tcgetattr(0, &t) == 0);
    errno = 0;
    CHECK(tcgetattr(p[0], &t) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcgetattr(99, &t) == -1 && errno == EBADF);
    errno = 0;
    CHECK(tcsetattr(p[1], TCSANOW, &t) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcdrain(p[1]) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcflush(p[1], TCIFLUSH) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcflow(p[1], TCOON) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcsendbreak(p[1], 0) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcsetattr(0, 99, &t) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(tcflush(0, 7) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(tcflow(0, 9) == -1 && errno == EINVAL);
    errno = 0;
    /* An int argument of ioctl has undefined high 32 bits (AAPCS64): the
     * requests that take one by value read the low half. Called here as a
     * long with bit 32 set and the int in the low half. */
    {
        int (*dirty)(int, int, long) = (int (*)(int, int, long))(void *)ioctl;
        long high = 1L << 32;
        CHECK(dirty(0, TCFLSH, high | TCIFLUSH) == 0);
        CHECK(dirty(0, TCXONC, high | TCOON) == 0);
        CHECK(dirty(0, TCSBRK, high) == 0);
        CHECK(dirty(0, TCFLSH, high | 7) == -1 && errno == EINVAL);
        errno = 0;
    }
    CHECK(cfsetispeed(&t, 0777777) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(cfsetospeed(&t, 0777777) == -1 && errno == EINVAL);
    CHECK(close(p[0]) == 0 && close(p[1]) == 0);
    say("posix-tty: errors ok\n");
    return 0;
}

/* The settings a terminal opens with, and the round trip of every field,
 * the speeds among them. */
static int settings(struct termios *saved) {
    CHECK(tcgetattr(0, saved) == 0);
    CHECK((saved->c_lflag & (ICANON | ECHO | ISIG)) == (ICANON | ECHO | ISIG));
    CHECK(saved->c_cc[VMIN] == 1 && saved->c_cc[VTIME] == 0);
    CHECK(saved->c_cc[VINTR] == 3 && saved->c_cc[VERASE] == 0x7f && saved->c_cc[VEOF] == 4);
    CHECK((saved->c_iflag & ICRNL) && (saved->c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR));
    CHECK((saved->c_cflag & CS8) == CS8 && cfgetispeed(saved) == B38400);

    struct termios t = *saved, back;
    CHECK(cfsetispeed(&t, B9600) == 0 && cfsetospeed(&t, B115200) == 0);
    t.c_cc[VEOF] = 0x05;
    t.c_cc[VMIN] = 7;
    t.c_cc[VTIME] = 3;
    CHECK(tcsetattr(0, TCSANOW, &t) == 0);
    memset(&back, 0, sizeof back);
    CHECK(tcgetattr(0, &back) == 0);
    CHECK(same(&back, &t));
    struct termios generic;
    CHECK(ioctl_getattr(0, &generic) == 0 && same(&generic, &t) && generic.c_line == 0);
    CHECK(cfgetispeed(&back) == B9600 && cfgetospeed(&back) == B115200);
    CHECK(cfsetspeed(&t, B38400) == 0 && cfgetispeed(&t) == B38400 && cfgetospeed(&t) == B38400);
    CHECK(tcsetattr(0, TCSADRAIN, saved) == 0);
    CHECK(tcgetattr(0, &back) == 0 && same(&back, saved));
    say("posix-tty: settings ok\n");
    return 0;
}

/* Raw input: single bytes with no echo and no wait for a line; then the
 * canonical read again after the settings are restored. */
static int raw_and_canonical(const struct termios *saved) {
    struct termios raw = *saved, back;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSANOW, &raw) == 0);
    CHECK(tcgetattr(0, &back) == 0 && same(&back, &raw));
    for (int i = 0; i < 3; i++) {
        say("posix-tty: raw read %d waits\n", i);
        unsigned char c = 0;
        CHECK(read(0, &c, 1) == 1);
        say("posix-tty: raw read %d gave 0x%02x\n", i, c);
    }
    CHECK(tcsetattr(0, TCSAFLUSH, saved) == 0);
    CHECK(tcgetattr(0, &back) == 0 && same(&back, saved));
    say("posix-tty: attributes restored\n");

    say("posix-tty: canonical read waits\n");
    char line[64];
    ssize_t n = read(0, line, sizeof line);
    CHECK(n == 3 && memcmp(line, "hi\n", 3) == 0);
    say("posix-tty: canonical read gave %d bytes\n", (int)n);
    return 0;
}

/* Input typed and not read goes with tcflush and with TCSAFLUSH. The bytes
 * wait in the line (canonical) or in the queue (VMIN 0 with VTIME 1 lets
 * a read give them): a read that gives none shows the flush. */
/* Waits until the byte typed is in the queue. A fixed pause is no wait: under
 * a virtual clock that runs ahead while the guest sleeps, it ends before the
 * host has typed anything. */
static int wait_for_input(void) {
    struct pollfd in = {.fd = 0, .events = POLLIN};
    return poll(&in, 1, -1) == 1 && (in.revents & POLLIN) ? 0 : -1;
}

static int flushing(const struct termios *saved) {
    struct termios timed = *saved, back;
    timed.c_lflag &= ~(tcflag_t)ICANON;
    timed.c_cc[VMIN] = 0;
    timed.c_cc[VTIME] = 1;
    char c[16];

    CHECK(tcsetattr(0, TCSANOW, &timed) == 0);
    say("posix-tty: type junk\n");
    CHECK(wait_for_input() == 0);
    CHECK(tcflush(0, TCIFLUSH) == 0);
    CHECK(read(0, c, sizeof c) == 0);
    say("posix-tty: tcflush dropped the input\n");

    say("posix-tty: type more junk\n");
    CHECK(wait_for_input() == 0);
    CHECK(tcsetattr(0, TCSAFLUSH, &timed) == 0);
    CHECK(read(0, c, sizeof c) == 0);
    say("posix-tty: TCSAFLUSH dropped the input\n");

    /* Input typed after the flush is read. */
    struct termios waiting = timed;
    waiting.c_cc[VMIN] = 1;
    waiting.c_cc[VTIME] = 0;
    CHECK(tcsetattr(0, TCSANOW, &waiting) == 0);
    say("posix-tty: type k\n");
    CHECK(read(0, c, sizeof c) == 1 && c[0] == 'k');
    say("posix-tty: input after a flush is read\n");
    CHECK(tcdrain(1) == 0);
    CHECK(tcsetattr(0, TCSANOW, saved) == 0);
    CHECK(tcgetattr(0, &back) == 0 && same(&back, saved));
    return 0;
}

/* tcflow(TCION) a moment after tcflow(TCOOFF), from a thread. */
static void *release(void *arg) {
    (void)arg;
    pause_ms(200);
    return (void *)(long)tcflow(1, TCOON);
}

static volatile sig_atomic_t drain_signal_count;
static volatile sig_atomic_t drain_admission_jumping;
static sigjmp_buf drain_admission_jump;
static void on_drain_signal(int signal) {
    (void)signal;
    ++drain_signal_count;
    if (drain_admission_jumping == 2) pthread_exit((void *)0x225);
    if (drain_admission_jumping) siglongjmp(drain_admission_jump, 1);
}
struct drain_signal_run { pthread_t to; int restart; };
static void *interrupt_drain(void *argument) {
    struct drain_signal_run *run = argument;
    pause_ms(20);
    if (pthread_kill(run->to, SIGUSR1) != 0) return (void *)1;
    if (run->restart) {
        pause_ms(20);
        if (tcflow(1, TCOON) != 0) return (void *)2;
    }
    return NULL;
}

/* A real signal cancels pending output twice; restart keeps waiting until
 * the stopped output is released. These timings do not identify a wire step. */
static int drain_signals(void) {
    struct sigaction action = {0}, previous;
    action.sa_handler = on_drain_signal;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &action, &previous) == 0);
    for (int pass = 0; pass < 3; ++pass) {
        action.sa_flags = pass == 2 ? SA_RESTART : 0;
        CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
        CHECK(tcflow(1, TCOOFF) == 0);
        CHECK(PUT(1, "posix-tty: signalled drain prefix\n"));
        struct drain_signal_run run = {pthread_self(), pass == 2};
        pthread_t sender;
        CHECK(pthread_create(&sender, NULL, interrupt_drain, &run) == 0);
        errno = 0;
        int result = tcdrain(1), error = errno;
        void *sent = (void *)1;
        CHECK(pthread_join(sender, &sent) == 0 && sent == NULL);
        CHECK(drain_signal_count == pass + 1);
        if (pass == 2) {
            CHECK(result == 0);
        } else {
            CHECK(result == -1 && error == EINTR);
            CHECK(tcflow(1, TCOON) == 0 && tcdrain(1) == 0);
        }
    }
    CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
    say("posix-tty: tcdrain real signals twice and SA_RESTART ok\n");
    return 0;
}

/* The test executable fills normal authenticated read records directly;
 * actual tcdrain and its real signal handling use the POSIX interface. */
extern unsigned long long stafeto_probe_drain_read(unsigned long long key);
struct admission_release { pthread_t main; unsigned long long reader; int release; };
static void *admission_signal(void *argument) {
    struct admission_release *run = argument;
    pause_ms(20);
    if (pthread_kill(run->main, SIGUSR1) != 0) return (void *)1;
    if (run->release) {
        pause_ms(20);
        if (stafeto_probe_drain_read(run->reader) != 0) return (void *)2;
        if (tcflow(1, TCOON) != 0) return (void *)4;
    }
    return NULL;
}
static void *cancelled_admission_drain(void *unused) {
    (void)unused;
    return (void *)(long)(tcdrain(1) == 0 ? 1 : 2);
}
static int drain_admission(void) {
    struct sigaction action = {0}, previous;
    action.sa_handler = on_drain_signal;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &action, &previous) == 0);
    enum { DRAIN_READS = 8 };
    unsigned long long readers[DRAIN_READS];
    for (int i = 0; i < DRAIN_READS; ++i) {
        readers[i] = stafeto_probe_drain_read(0);
        if (readers[i] == 0 || readers[i] == ~0ULL) say("posix-tty: admission reader %d failed\n", i);
        CHECK(readers[i] != 0 && readers[i] != ~0ULL);
    }
    CHECK(stafeto_probe_drain_read(0) == ~0ULL);
    CHECK(tcflow(1, TCOOFF) == 0);
    CHECK(PUT(1, "posix-tty: abandoned admission prefix\n"));
    pthread_t cancelled;
    CHECK(pthread_create(&cancelled, NULL, cancelled_admission_drain, NULL) == 0);
    pause_ms(20);
    CHECK(pthread_cancel(cancelled) == 0);
    void *cancelled_result;
    CHECK(pthread_join(cancelled, &cancelled_result) == 0);
    if (cancelled_result != PTHREAD_CANCELED) {
        (void)tcflow(1, TCOON);
        say("posix-tty: pending drain cancellation returned %ld instead of PTHREAD_CANCELED\n", (long)cancelled_result);
    }
    CHECK(cancelled_result == PTHREAD_CANCELED);
    struct admission_release jumping = {pthread_self(), readers[0], 0};
    pthread_t jumper;
    CHECK(pthread_create(&jumper, NULL, admission_signal, &jumping) == 0);
    if (sigsetjmp(drain_admission_jump, 1) == 0) {
        drain_admission_jumping = 1;
        (void)tcdrain(1);
        drain_admission_jumping = 0;
        CHECK(0);
    }
    drain_admission_jumping = 0;
    void *jumped;
    CHECK(pthread_join(jumper, &jumped) == 0 && jumped == NULL);
    CHECK(stafeto_probe_drain_read(0) == ~0ULL);
    for (int restart = 0; restart < 2; ++restart) {
        action.sa_flags = restart ? SA_RESTART : 0;
        CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
        CHECK(tcflow(1, TCOOFF) == 0);
        CHECK(PUT(1, "posix-tty: admission drain prefix\n"));
        struct admission_release run = {pthread_self(), readers[0], restart};
        pthread_t sender;
        CHECK(pthread_create(&sender, NULL, admission_signal, &run) == 0);
        errno = 0;
        int drained = tcdrain(1), error = errno;
        void *result;
        CHECK(pthread_join(sender, &result) == 0 && result == NULL);
        if (restart) CHECK(drained == 0);
        else {
            CHECK(drained == -1 && error == EINTR);
            CHECK(tcflow(1, TCOON) == 0 && tcdrain(1) == 0);
        }
    }
    for (int i = 1; i < DRAIN_READS; ++i) {
        CHECK(stafeto_probe_drain_read(readers[i]) == 0);
    }
    // With capacity available, the same real cancellation must release
    // an admitted WAIT and its physical observer before thread cleanup.
    CHECK(tcflow(1, TCOOFF) == 0);
    CHECK(PUT(1, "posix-tty: admitted cancellation prefix\n"));
    CHECK(pthread_create(&cancelled, NULL, cancelled_admission_drain, NULL) == 0);
    pause_ms(20);
    CHECK(pthread_cancel(cancelled) == 0);
    CHECK(pthread_join(cancelled, &cancelled_result) == 0 && cancelled_result == PTHREAD_CANCELED);
    for (int i = 0; i < DRAIN_READS; ++i) {
        readers[i] = stafeto_probe_drain_read(0);
        CHECK(readers[i] != 0 && readers[i] != ~0ULL);
    }
    for (int i = 0; i < DRAIN_READS; ++i) CHECK(stafeto_probe_drain_read(readers[i]) == 0);
    CHECK(tcflow(1, TCOON) == 0 && tcdrain(1) == 0);
    CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
    say("posix-tty: drain admission waits at eight reads; EINTR, SA_RESTART, cancellation and siglongjmp ok\n");
    return 0;
}

/* Exact paid custody must survive a true jump and a deeper subsequent call. */
extern int stafeto_probe_resident_drains(int waiting);
extern int stafeto_probe_drain_cleanup_rotation(void);
static __attribute__((noinline)) int deeper_drain(int depth) {
    volatile int keep = depth;
    int result = depth ? deeper_drain(depth - 1) : tcdrain(1);
    return result + (keep == -1);
}
static int wait_for_admitted_drain(void) {
    for (int turn = 0; turn < 500; ++turn) {
        if (stafeto_probe_resident_drains(1) == 1) return 0;
        pause_ms(1);
    }
    return 1;
}
static void *jump_admitted_drain(void *argument) {
    pthread_t *main = argument;
    if (wait_for_admitted_drain()) return (void *)1;
    return (void *)(long)pthread_kill(*main, SIGUSR1);
}
static void *departing_admitted_drain(void *argument) {
    if (argument && pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL)) return (void *)1;
    return (void *)(long)(deeper_drain(8) == 0 ? 2 : 3);
}
static int drain_abandonment(void) {
    struct sigaction action = {0}, previous;
    action.sa_handler = on_drain_signal;
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaction(SIGUSR1, &action, &previous) == 0);
    CHECK(stafeto_probe_resident_drains(0) == 0);
    for (volatile int pass = 0; pass < 40; ++pass) {
        CHECK(tcflow(1, TCOOFF) == 0);
        CHECK(PUT(1, "posix-tty: jump-held drain prefix\n"));
        pthread_t main = pthread_self(), sender;
        CHECK(pthread_create(&sender, NULL, jump_admitted_drain, &main) == 0);
        if (sigsetjmp(drain_admission_jump, 1) == 0) {
            drain_admission_jumping = 1;
            (void)deeper_drain(8);
            drain_admission_jumping = 0;
            CHECK(0);
        }
        drain_admission_jumping = 0;
        void *sent;
        CHECK(pthread_join(sender, &sent) == 0 && sent == NULL);
        if (pass == 0) {
            CHECK(stafeto_probe_drain_cleanup_rotation() == 0);
            say("posix-tty: handle-limit WAIT cleanup permits later READY local release\n");
        }
        CHECK(tcflow(1, TCOON) == 0);
        /* The new SP is deeper than the abandoned owner. Ordinary frame-only
         * reclamation cannot establish that the old call was abandoned. */
        CHECK(deeper_drain(16) == 0);
        CHECK(stafeto_probe_resident_drains(0) == 0);
    }
    /* pthread_exit in a signal handler and asynchronous cancellation inside
     * tcdrain are engineering lifetime stress, outside defined POSIX safety. */
    for (int asynchronous = 0; asynchronous < 2; ++asynchronous) {
        CHECK(tcflow(1, TCOOFF) == 0);
        CHECK(PUT(1, "posix-tty: departing drain prefix\n"));
        drain_admission_jumping = asynchronous ? 0 : 2;
        pthread_t owner;
        CHECK(pthread_create(&owner, NULL, departing_admitted_drain, (void *)(long)asynchronous) == 0);
        CHECK(wait_for_admitted_drain() == 0);
        if (asynchronous) CHECK(pthread_cancel(owner) == 0);
        else CHECK(pthread_kill(owner, SIGUSR1) == 0);
        void *ended;
        CHECK(pthread_join(owner, &ended) == 0);
        CHECK(ended == (asynchronous ? PTHREAD_CANCELED : (void *)0x225));
        drain_admission_jumping = 0;
        CHECK(tcflow(1, TCOON) == 0 && deeper_drain(16) == 0);
        CHECK(stafeto_probe_resident_drains(0) == 0);
    }
    unsigned long long readers[8];
    for (int i = 0; i < 8; ++i) {
        readers[i] = stafeto_probe_drain_read(0);
        CHECK(readers[i] != 0 && readers[i] != ~0ULL);
    }
    for (int i = 0; i < 8; ++i) CHECK(stafeto_probe_drain_read(readers[i]) == 0);
    CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
    say("posix-tty: 40 admitted drain jumps, deeper calls and genuine End retain no unpaid custody\n");
    return 0;
}

static int output(void) {
    /* STOP and START go out as they are, between the bytes written. */
    CHECK(PUT(1, "<") && tcflow(1, TCIOFF) == 0 && PUT(1, ">"));
    CHECK(PUT(1, "(") && tcflow(1, TCION) == 0 && PUT(1, ")\n"));
    /* The bytes still in the discipline are dropped by the flush below;
     * the marker leaves first. */
    CHECK(tcdrain(1) == 0);

    /* The output the driver did not take is dropped: stopped, written,
     * flushed, started. */
    CHECK(tcflow(1, TCOOFF) == 0);
    CHECK(PUT(1, "posix-tty: dropped by tcflush\n"));
    CHECK(tcflush(1, TCOFLUSH) == 0);
    CHECK(tcflow(1, TCOON) == 0);
    CHECK(tcdrain(1) == 0);
    say("posix-tty: output flushed\n");

    /* A completed write leaves a paced UART software tail as well as any
     * local terminal bytes. Flushing drops the captured tail; the next
     * write remains visible through the same public terminal descriptor. */
    CHECK(tcdrain(1) == 0);
    char backlog[896];
    memset(backlog, '.', sizeof backlog);
    const char forbidden[] = "posix-tty: stale UART software tail\n";
    memcpy(backlog + sizeof backlog - sizeof forbidden + 1, forbidden, sizeof forbidden - 1);
    CHECK(write(1, backlog, sizeof backlog) == (ssize_t)sizeof backlog);
    CHECK(tcflush(1, TCOFLUSH) == 0);
    CHECK(PUT(1, "\nposix-tty: fresh UART software tail\n"));
    CHECK(tcdrain(1) == 0);
    say("posix-tty: UART software output flush acknowledged\n");


    /* tcdrain waits while the output is stopped, and returns once it
     * went. */
    pthread_t releasing;
    CHECK(tcflow(1, TCOOFF) == 0);
    CHECK(PUT(1, "posix-tty: held by tcflow\n"));
    long long start = now_ms();
    CHECK(pthread_create(&releasing, NULL, release, NULL) == 0);
    CHECK(tcdrain(1) == 0);
    long long waited = now_ms() - start;
    void *result = (void *)1;
    CHECK(pthread_join(releasing, &result) == 0 && result == NULL);
    say("posix-tty: tcdrain waited %lld ms\n", waited);
    CHECK(waited >= 150);
    CHECK(tcsendbreak(0, 0) == 0);
    CHECK(drain_signals() == 0);
    CHECK(drain_admission() == 0);
    CHECK(drain_abandonment() == 0);
    say("posix-tty: output ok\n");
    return 0;
}

/* The names of terminals: opened by the layer, the same terminal through
 * every descriptor, carried to a child by fork. */
extern int tty_virtual_names(void);
static int names(const struct termios *saved) {
    struct stat info;
    int refused = tty_virtual_names();
    if (refused) { say("posix-tty: names of the terminal gave %d\n", refused); return 80 + refused; }
    say("posix-tty: the layer refused the operations on the names of the terminal\n");
    CHECK(stat("/dev/console", &info) == 0 && S_ISCHR(info.st_mode));
    CHECK(stat("/dev/tty", &info) == 0 && S_ISCHR(info.st_mode));
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    CHECK(fd > 2);
    CHECK(fstat(fd, &info) == 0 && S_ISCHR(info.st_mode));
    CHECK(isatty(fd) == 1);
    char *name = ttyname(fd);
    CHECK(name != NULL && strcmp(name, "/dev/console") == 0);
    struct termios t;
    CHECK(tcgetattr(fd, &t) == 0 && same(&t, saved));
    struct termios generic;
    CHECK(ioctl_getattr(fd, &generic) == 0 && same(&generic, &t) && generic.c_line == 0);
    CHECK(PUT(fd, "posix-tty: written through /dev/console\n"));
    /* /dev/tty is the controlling terminal of the caller's session, and
     * this session has none: ENXIO (sessions() opens it with one). */
    errno = 0;
    CHECK(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    errno = 0;
    CHECK(open("/dev/console", O_RDONLY | O_DIRECTORY) == -1 && errno == ENOTDIR);
    errno = 0;
    CHECK(open("/dev/console/", O_RDWR) == -1 && errno == ENOTDIR);
    int copy = dup(fd);
    CHECK(copy > fd && isatty(copy) == 1 && close(copy) == 0);

    /* One terminal behind every name: the settings written through fd are
     * the ones fd 0 reads. */
    struct termios changed = *saved;
    changed.c_cc[VMIN] = 5;
    CHECK(tcsetattr(fd, TCSANOW, &changed) == 0);
    CHECK(tcgetattr(0, &t) == 0 && t.c_cc[VMIN] == 5);

    /* fork: the child's session with the service serves its copy of fd. */
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        struct termios in_child;
        if (tcgetattr(fd, &in_child) != 0 || in_child.c_cc[VMIN] != 5) _exit(31);
        in_child.c_cc[VMIN] = 9;
        if (tcsetattr(fd, TCSANOW, &in_child) != 0) _exit(32);
        if (!PUT(fd, "posix-tty: child wrote through /dev/console\n")) _exit(33);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
    CHECK(tcgetattr(0, &t) == 0 && t.c_cc[VMIN] == 9);

    /* posix_spawn: the descriptor opened without FD_CLOEXEC is inherited,
     * and a file action opens the name at 5; both are the terminal in the
     * child, whose session with the service the spawn gives it. */
    char inherited[16];
    snprintf(inherited, sizeof inherited, "%d", fd);
    int fd2 = open("/dev/console", O_RDWR);
    CHECK(fd2 > 2);
    CHECK(tcgetattr(fd2, &t) == 0);
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_addopen(&actions, 5, "/dev/console", O_RDWR, 0) == 0);
    char *args[] = {"posix-tty", "spawned", inherited, "5", NULL};
    char *no_environment[] = {NULL};
    pid_t spawned;
    int spawn_error = posix_spawn(&spawned, "/bin/posix-tty", &actions, NULL, args, no_environment);
    if (spawn_error != 0) say("posix-tty: terminal spawn error %d\n", spawn_error);
    CHECK(spawn_error == 0);
    CHECK(waitpid(spawned, &status, 0) == spawned && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0);
    CHECK(close(fd2) == 0);
    CHECK(tcgetattr(0, &t) == 0 && t.c_cc[VMIN] == 11);
    CHECK(tcsetattr(fd, TCSANOW, saved) == 0);
    CHECK(close(fd) == 0);
    say("posix-tty: names ok\n");
    return 0;
}

/* TtySignal through the process's own session: the process service takes
 * it from the terminal service alone. */
extern int stafeto_probe_tty_signal(int pgid, int signal);
extern int stafeto_probe_trusted_terminal(int target, int newborn);
extern int stafeto_probe_terminal_edge(unsigned group);
static volatile sig_atomic_t winches;
static void winch(int number) { (void)number; ++winches; }
static int catch_winch(void) {
    struct sigaction action = {0};
    action.sa_handler = winch;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART;
    return sigaction(SIGWINCH, &action, NULL);
}

/* Live members have distinct signal pages and routers. A walk delivers to
 * several members per step and scans at most 256 slots. The terminal waits
 * for the process service's answer to the request alone, so the size of the
 * group does not lengthen the wait: 16 members make two steps of the walk,
 * 64 make eight.
 * A record has at most 32 children, so a crowd of 64 grows in branches of
 * 16: a branch is a child of the caller with 15 children of its own. */
static void crowd_member(int ready_fd) {
    winches = 0;
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGWINCH);
    if (sigprocmask(SIG_BLOCK, &block, &old) != 0) _exit(119);
    if (catch_winch() != 0 || write(ready_fd, "r", 1) != 1) _exit(119);
    /* The last member of 64 is forked long after the first, and a timeout of
     * sleeps runs out at once while the machine is idle: wait for the signal
     * itself, with the signal blocked until the wait. */
    alarm(300);
    while (winches == 0) sigsuspend(&old);
    alarm(0);
    sigprocmask(SIG_SETMASK, &old, NULL);
    if (winches != 1) say("posix-tty: crowd handler count %d\n", (int)winches);
    if (winches != 1) _exit(121);
}

static int terminal_crowd(int members) {
    enum { BRANCH = 16, BRANCHES_MAX = 4 };
    int branches = members / BRANCH;
    int ready[2];
    if (branches > BRANCHES_MAX || pipe(ready) != 0) return 117;
    pid_t children[BRANCHES_MAX];
    for (int i = 0; i < branches; ++i) {
        children[i] = fork();
        if (children[i] < 0) {
            say("posix-tty: crowd branch fork failed, errno %d\n", errno);
            return 118;
        }
        if (children[i] == 0) {
            pid_t own[BRANCH - 1];
            for (int j = 0; j < BRANCH - 1; ++j) {
                own[j] = fork();
                if (own[j] < 0) {
                    say("posix-tty: crowd fork %d failed, errno %d\n", j, errno);
                    _exit(120);
                }
                if (own[j] == 0) {
                    crowd_member(ready[1]);
                    _exit(0);
                }
            }
            crowd_member(ready[1]);
            for (int j = 0; j < BRANCH - 1; ++j) {
                int status = 0;
                if (waitpid(own[j], &status, 0) != own[j] || !WIFEXITED(status) || WEXITSTATUS(status) != 0) _exit(124);
            }
            _exit(0);
        }
    }
    /* With its own end closed, members that end early show as end of file. */
    if (close(ready[1]) != 0) return 126;
    char byte;
    for (int i = 0; i < branches * BRANCH; ++i)
        if (read(ready[0], &byte, 1) != 1 || byte != 'r') {
            say("posix-tty: crowd member %d of %d did not get ready\n", i, branches * BRANCH);
            return 122;
        }
    if (stafeto_probe_trusted_terminal(getpgrp(), 0) != 0) return 123;
    for (int i = 0; i < branches; ++i) {
        int status = 0;
        if (waitpid(children[i], &status, 0) != children[i] ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            say("posix-tty: crowd branch %d status %d\n", i, status);
            return 125;
        }
    }
    if (close(ready[0]) != 0) return 126;
    say("posix-tty: terminal signal reached %d members\n", branches * BRANCH);
    return 0;
}


static volatile sig_atomic_t hups;
static void on_hup(int signal) { if (signal == SIGHUP) ++hups; }

static volatile sig_atomic_t burst[3];
static void on_burst(int signal) {
    ++burst[signal == SIGINT ? 0 : signal == SIGQUIT ? 1 : 2];
}

static int job_foreground(int fd, pid_t group);

/* Three signals of the terminal typed at once reach the foreground group,
 * each once. The process service of this image queues one walk of the
 * terminal, so the second and third are refused with AGAIN until the first
 * walk is over, and the terminal service sends them again. */
static int terminal_burst(int tty) {
    int ready[2];
    if (pipe(ready) != 0) return 140;
    pid_t child = fork();
    if (child < 0) return 141;
    if (child == 0) {
        sigset_t block, old;
        sigemptyset(&block);
        sigaddset(&block, SIGINT);
        sigaddset(&block, SIGQUIT);
        sigaddset(&block, SIGTSTP);
        struct sigaction action = {0};
        action.sa_handler = on_burst;
        sigemptyset(&action.sa_mask);
        if (setpgid(0, 0) != 0 || sigprocmask(SIG_BLOCK, &block, &old) != 0) _exit(142);
        if (sigaction(SIGINT, &action, NULL) != 0 || sigaction(SIGQUIT, &action, NULL) != 0 ||
            sigaction(SIGTSTP, &action, NULL) != 0 || write(ready[1], "r", 1) != 1) _exit(143);
        alarm(300);
        while (burst[0] == 0 || burst[1] == 0 || burst[2] == 0) sigsuspend(&old);
        _exit(burst[0] == 1 && burst[1] == 1 && burst[2] == 1 ? 0 : 144);
    }
    char byte;
    if (read(ready[0], &byte, 1) != 1 || byte != 'r') return 145;
    if (job_foreground(tty, child) != 0) return 146;
    say("posix-tty: type three signals\n");
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        say("posix-tty: burst status %d\n", status);
        return 147;
    }
    if (job_foreground(tty, getpgrp()) != 0) return 148;
    if (close(ready[0]) != 0 || close(ready[1]) != 0) return 149;
    say("posix-tty: three signals in a row ok\n");
    return 0;
}

static int job_foreground(int fd, pid_t group) {
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGTTOU);
    if (sigprocmask(SIG_BLOCK, &block, &old) != 0) return -1;
    int result = tcsetpgrp(fd, group);
    if (sigprocmask(SIG_SETMASK, &old, NULL) != 0) return -1;
    return result;
}

/* An already armed read rechecks foreground on Take before consuming input. */
static int foreground_recheck(int fd) {
    int gate[2], ready[2], status;
    CHECK(pipe(gate) == 0 && pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        char byte, line[4];
        if (setpgid(0, 0) != 0 || write(ready[1], "r", 1) != 1
            || read(gate[0], &byte, 1) != 1) _exit(141);
        if (read(fd, line, sizeof line) != 2 || line[0] != 'r' || line[1] != '\n') _exit(142);
        _exit(0);
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(job_foreground(fd, child) == 0 && write(gate[1], "g", 1) == 1);
    pause_ms(80);
    CHECK(job_foreground(fd, getpgrp()) == 0);
    say("posix-tty: foreground changed during read\n");
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTIN);
    CHECK(job_foreground(fd, child) == 0 && kill(child, SIGCONT) == 0);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(job_foreground(fd, getpgrp()) == 0);
    CHECK(close(gate[0]) == 0 && close(gate[1]) == 0 && close(ready[0]) == 0 && close(ready[1]) == 0);
    return 0;
}

static int terminal_detach(int fd) {
    struct sigaction ignore = {0}, saved;
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    CHECK(sigaction(SIGHUP, &ignore, &saved) == 0);
    int ready[2], gate[2], status;
    CHECK(pipe(ready) == 0 && pipe(gate) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        char line[4];
        winches = 0;
        if (setpgid(0, 0) != 0 || catch_winch() != 0 || ioctl(fd, TIOCNOTTY, 0) != 0) _exit(143);
        errno = 0;
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(144);
        errno = 0;
        if (tcgetsid(fd) != -1 || errno != ENOTTY || getpgrp() != getpid()) _exit(145);
        if (write(ready[1], "r", 1) != 1 || read(gate[0], line, 1) != 1 || winches != 1) _exit(146);
        if (read(fd, line, sizeof line) != 2 || line[0] != 'd' || line[1] != '\n') _exit(147);
        _exit(0);
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1 && kill(-child, SIGWINCH) == 0 && write(gate[1], "g", 1) == 1);
    say("posix-tty: detached reader still uses open fd\n");
    CHECK(waitpid(child, &status, 0) == child);
    if (status != 0) say("posix-tty: detached child status %x\n", status);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        if (open("/dev/tty", O_RDWR) < 0 || write(ready[1], "r", 1) != 1 || read(gate[0], &byte, 1) != 1) _exit(148);
        errno = 0;
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(149);
        errno = 0;
        if (tcgetsid(fd) != -1 || errno != ENOTTY) _exit(150);
        _exit(0);
    }
    CHECK(read(ready[0], &byte, 1) == 1);
    CHECK(ioctl(fd, TIOCNOTTY, 0) == 0);
    errno = 0;
    CHECK(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    CHECK(ioctl(fd, TIOCSCTTY, 0) == 0 && tcgetsid(fd) == getpid());
    CHECK(write(gate[1], "g", 1) == 1);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    child = fork();
    CHECK(child >= 0);
    if (child == 0) _exit(open("/dev/tty", O_RDWR) >= 0 && tcgetsid(fd) == getsid(0) ? 0 : 151);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(ready[0]) == 0 && close(ready[1]) == 0 && close(gate[0]) == 0 && close(gate[1]) == 0);
    CHECK(sigaction(SIGHUP, &saved, NULL) == 0);
    say("posix-tty: personal detach and fresh attachment ok\n");
    return 0;
}

static int terminal_jobs(int fd) {
    struct termios saved, settings;
    CHECK(tcgetattr(fd, &saved) == 0);
    settings = saved;
    settings.c_lflag |= ICANON | ISIG;
    CHECK(tcsetattr(fd, TCSANOW, &settings) == 0);
    int recheck = foreground_recheck(fd);
    if (recheck) return recheck;
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        if (setpgid(0, 0) != 0) _exit(131);
        char bytes[4];
        if (read(fd, bytes, sizeof bytes) != 2 || bytes[0] != 'j' || bytes[1] != '\n') _exit(132);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTIN);
    CHECK(job_foreground(fd, child) == 0);
    CHECK(kill(child, SIGCONT) == 0);
    /* The same pending terminal operation proceeds after the default stop. */
    CHECK(kill(child, SIGSTOP) == 0);
    CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    CHECK(kill(child, SIGCONT) == 0);
    say("posix-tty: stopped reader resumed\n");
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(job_foreground(fd, getpgrp()) == 0);

    settings.c_lflag |= TOSTOP;
    CHECK(tcsetattr(fd, TCSANOW, &settings) == 0);
    child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        sigset_t block;
        sigemptyset(&block);
        sigaddset(&block, SIGTTIN);
        if (setpgid(0, 0) != 0 || sigprocmask(SIG_BLOCK, &block, NULL) != 0) _exit(158);
        char byte;
        errno = 0;
        if (read(fd, &byte, 1) != -1 || errno != EIO) _exit(159);
        /* TTOU was inherited blocked: TOSTOP permits this background write. */
        if (write(fd, "blocked-TTOU\n", 13) != 13) _exit(160);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    for (int change = 0; change < 2; ++change) {
        child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            sigset_t block;
            sigemptyset(&block);
            sigaddset(&block, SIGTTOU);
            if (sigprocmask(SIG_UNBLOCK, &block, NULL) != 0 || setpgid(0, 0) != 0) _exit(133);
            int result = change ? tcsetattr(fd, TCSANOW, &settings) : (int)write(fd, "job-output\n", 11);
            _exit(result == (change ? 0 : 11) ? 0 : 134);
        }
        CHECK(waitpid(child, &status, WUNTRACED) == child && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTTOU);
        CHECK(job_foreground(fd, child) == 0);
        CHECK(kill(child, SIGCONT) == 0);
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(job_foreground(fd, getpgrp()) == 0);
    }
    CHECK(tcsetattr(fd, TCSANOW, &saved) == 0);
    say("posix-tty: job control ok\n");
    return 0;
}

/* The leader A of a new session, a child of "run" (XBD 11.1.3,
 * tcsetpgrp, tcgetpgrp, tcgetsid): a member of its session that opens the
 * console takes nothing; A's open with O_NOCTTY takes nothing either; its
 * open without takes the console, whose foreground group is A's; a group
 * of another session cannot be the foreground (EPERM), one of A's session
 * can. The exit code names the check that failed. */
static int leader(pid_t other_group) {
    if (setsid() != getpid()) return 51;
    errno = 0;
    if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) return 52;
    /* A member that opens the console does not make it the session's. */
    pid_t member = fork();
    if (member < 0) return 53;
    if (member == 0) {
        int fd = open("/dev/console", O_RDWR);
        if (fd < 0) _exit(1);
        errno = 0;
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(2);
        _exit(0);
    }
    int status = 0;
    if (waitpid(member, &status, 0) != member || !WIFEXITED(status)) return 54;
    if (WEXITSTATUS(status) != 0) return 60 + WEXITSTATUS(status);
    errno = 0;
    if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) return 55;
    int quiet = open("/dev/console", O_RDWR | O_NOCTTY);
    if (quiet < 0) return 56;
    errno = 0;
    if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) return 57;
    errno = 0;
    if (tcgetpgrp(quiet) != -1 || errno != ENOTTY) return 58;
    int early_gate[2];
    if (pipe(early_gate) != 0) return 152;
    pid_t early = fork();
    if (early < 0) return 153;
    if (early == 0) {
        char byte;
        if (read(early_gate[0], &byte, 1) != 1) _exit(154);
        errno = 0;
        if (open("/dev/tty", O_RDWR) != -1 || errno != ENXIO) _exit(155);
        _exit(0);
    }
    /* The leader's open takes the console. */
    int console = open("/dev/console", O_RDWR);
    if (console < 0) return 70;
    int tty = open("/dev/tty", O_RDWR);
    if (tty < 0) return 71;
    if (tcgetpgrp(tty) != getpgrp()) return 72;
    if (tcgetsid(tty) != getpid()) return 73;
    if (tcgetpgrp(0) != getpgrp()) return 74;
    if (write(early_gate[1], "g", 1) != 1 || waitpid(early, &status, 0) != early
        || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 156;
    if (close(early_gate[0]) != 0 || close(early_gate[1]) != 0) return 157;
    sigset_t quiet_background;
    sigemptyset(&quiet_background);
    sigaddset(&quiet_background, SIGTTOU);
    if (sigprocmask(SIG_BLOCK, &quiet_background, NULL) != 0) return 135;
    /* A process cannot send a signal as the terminal, not even to the
     * foreground group of its own terminal's session. */
    if (stafeto_probe_tty_signal(getpgrp(), SIGWINCH) != EPERM) return 59;
    errno = 0;
    if (tcsetpgrp(tty, other_group) != -1 || errno != EPERM) return 75;
    errno = 0;
    if (tcsetpgrp(tty, 0) != -1 || errno != EINVAL) return 76;
    /* The real TERMINAL notary refuses a group from another session. */
    if (stafeto_probe_trusted_terminal(other_group, 0) != EPERM) return 95;

    /* A group of the session: a child in a group of its own. */
    int ready[2], go[2];
    if (pipe(ready) != 0 || pipe(go) != 0) return 77;
    pid_t child = fork();
    if (child < 0) return 78;
    if (child == 0) {
        char c = 0;
        if (catch_winch() != 0) _exit(1);
        winches = 0;
        if (write(ready[1], "r", 1) != 1) _exit(2);
        if (read(go[0], &c, 1) != 1 || c != 'g') _exit(3);
        if (getpgrp() != getpid()) _exit(4);
        if (winches != 1) _exit(5);
        _exit(0);
    }
    char c = 0;
    if (read(ready[0], &c, 1) != 1 || c != 'r') return 79;
    /* Parent setpgid must publish both of the child's pages before reply. */
    if (setpgid(child, child) != 0) return 96;
    /* Real signal_newborn with the child's index behind a controlled
     * cursor. The special service also counts actual delivery calls. */
    if (stafeto_probe_trusted_terminal(child, 1) != 0) return 97;
    if (tcsetpgrp(tty, child) != 0) return 80;
    if (tcgetpgrp(tty) != child) return 81;
    if (tcsetpgrp(tty, getpgrp()) != 0) return 82;
    if (tcgetpgrp(tty) != getpgrp()) return 83;
    /* Successful last-slot lookup and an absent group use all 256 words.
     * Only the special process image supplies the synthetic final word. */
    const pid_t edge = 0x7ffffffe;
    if (stafeto_probe_terminal_edge(edge) != 0) return 98;
    if (tcsetpgrp(tty, edge) != 0 || tcgetpgrp(tty) != edge) return 99;
    if (stafeto_probe_terminal_edge(0) != 0) return 100;
    errno = 0;
    if (tcsetpgrp(tty, edge) != -1 || errno != EPERM) return 106;
    if (tcsetpgrp(tty, getpgrp()) != 0) return 107;
    if (stafeto_probe_trusted_terminal(getpgrp(), 0) != 0) return 108;

    if (write(go[1], "g", 1) != 1) return 84;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 85;
    if (WEXITSTATUS(status) != 0) return 90 + WEXITSTATUS(status);
    int job_error = terminal_jobs(tty);
    if (job_error != 0) return job_error;
    int detach_error = terminal_detach(tty);
    if (detach_error != 0) return detach_error;
    int crowd_error = terminal_crowd(16);
    if (crowd_error != 0) return crowd_error;
    crowd_error = terminal_crowd(64);
    if (crowd_error != 0) return crowd_error;
    return terminal_burst(tty);
}

/* Sessions and the controlling terminal: "run" has none, its child A
 * (`leader`) makes a session and takes the console; a process cannot
 * send a signal as the terminal. */
static int sessions(void) {
    CHECK(catch_winch() == 0);
    winches = 0;
    CHECK(kill(getpid(), SIGWINCH) == 0);
    CHECK(winches == 1); /* Positive control of the foreign target. */
    winches = 0;
    CHECK(stafeto_probe_tty_signal(getpgrp(), SIGTERM) == EPERM);
    errno = 0;
    CHECK(tcgetpgrp(0) == -1 && errno == ENOTTY);
    errno = 0;
    CHECK(tcgetsid(0) == -1 && errno == ENOTTY);
    pid_t a = fork();
    CHECK(a >= 0);
    if (a == 0) _exit(leader(getpgrp()));
    int status = 0;
    CHECK(waitpid(a, &status, 0) == a && WIFEXITED(status));
    int code = WEXITSTATUS(status);
    if (code != 0) say("posix-tty: the leader failed with %d\n", code);
    CHECK(code == 0);
    CHECK(winches == 0);
    sigset_t pending;
    CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGWINCH) == 0);
    say("posix-tty: sessions ok\n");
    return 0;
}

/* Spawn terminal actions run with the child's attributes and identity.
 * Each child ends before the next acquires; the parent keeps no terminal. */
extern int stafeto_probe_terminal_full_exec(void);
static int terminal_child(int has_terminal, int descriptor, int again) {
    if (geteuid() != 0) return 109;
    if (getsid(0) != getpid()) return 101;
    errno = 0;
    int tty = open("/dev/tty", O_RDWR);
    if (!has_terminal) {
        if (tty != -1 || errno != ENXIO) return 102;
    } else {
        if (tty < 0 || tcgetsid(tty) != getpid()) return 103;
        if (close(tty) != 0) return 104;
    }
    if ((fcntl(5, F_GETFD) >= 0) != descriptor) return 105;
    if (again) {
        if (getuid() == 65534 && stafeto_probe_terminal_full_exec() != 0) return 116;
        execl("/bin/posix-tty", "posix-tty", "terminal-exec", has_terminal ? "1" : "0", descriptor ? "1" : "0", (char *)NULL);
        int error = errno;
        say("posix-tty: terminal exec error %d\n", error); tcdrain(1);
        return 110;
    }
    return 0;
}

extern int stafeto_probe_terminal_fake_start(void);
extern int stafeto_probe_terminal_fake_control(void);
extern unsigned stafeto_probe_terminal_fake_listen(void);
extern int stafeto_probe_terminal_fake_stop(void);
extern void stafeto_probe_terminal_fake_close(void);
static void *fake_terminal(void *unused) {
    (void)unused;
    return (void *)(size_t)stafeto_probe_terminal_fake_listen();
}

static int terminal_spawn_parent(void) {
    CHECK(setsid() == getpid());
    for (int test = 0; test < 8; ++test) {
        posix_spawn_file_actions_t actions;
        posix_spawnattr_t attr;
        CHECK(posix_spawn_file_actions_init(&actions) == 0);
        CHECK(posix_spawnattr_init(&attr) == 0);
        CHECK(posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID) == 0); /* SETSID */
        int flags = O_RDWR;
        if (test == 2) flags |= O_NOCTTY;
        if (test == 4) flags |= O_CLOEXEC;
        const char *path = test == 0 ? "/dev/tty" : "/dev/../dev/console";
        if (test == 5) path = "/dev/console/";
        CHECK(posix_spawn_file_actions_addopen(&actions, 5, path, flags, 0) == 0);
        if (test == 1 || test == 7) CHECK(posix_spawn_file_actions_addopen(&actions, 6, "/dev/tty", O_RDWR, 0) == 0);
        if (test == 3) CHECK(posix_spawn_file_actions_addclose(&actions, 5) == 0);
        if (test == 6) for (int i = 0; i < 32; ++i)
            CHECK(posix_spawn_file_actions_addopen(&actions, 5, "/dev/console", O_RDWR, 0) == 0);
        char *args[] = {"posix-tty", "terminal-child", test == 2 ? "0" : "1",
            test == 3 || test == 4 ? "0" : "1", NULL};
        char *env[] = {NULL};
        pthread_t listener;
        if (test == 7) {
            CHECK(setuid(65534) == 0 && geteuid() == 65534);
            CHECK(stafeto_probe_terminal_fake_start() == 0);
            CHECK(pthread_create(&listener, NULL, fake_terminal, NULL) == 0);
            CHECK(stafeto_probe_terminal_fake_control() == 0); /* Positive control. */
        }
        pid_t child;
        int error = posix_spawn(&child, test == 7 ? "/bin/posix-tty-suid" : "/bin/posix-tty", &actions, &attr, args, env);
        if (test == 0) CHECK(error == ENXIO);
        else if (test == 5) CHECK(error == ENOTDIR);
        else if (test == 6) CHECK(error == EMFILE);
        /* The console is root's (mode 0600): a caller that has dropped to nobody is refused the
         * open of the file action, and nothing reaches the counterfeit endpoint. The spawn of a
         * set-user-ID file by an unprivileged caller is the probe of posix-procs. */
        else if (test == 7) CHECK(error == EACCES);
        else {
            if (error != 0) say("posix-tty: spawn test %d failed with %d\n", test, error);
            CHECK(error == 0);
            int status;
            CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status));
            if (WEXITSTATUS(status)) say("posix-tty: terminal child failed %d\n", WEXITSTATUS(status));
            CHECK(WEXITSTATUS(status) == 0);
        }
        if (test == 7) {
            CHECK(stafeto_probe_terminal_fake_stop() == 0);
            void *received = NULL;
            CHECK(pthread_join(listener, &received) == 0);
            CHECK((size_t)received == 1); /* Only our positive control. */
            stafeto_probe_terminal_fake_close();
        }
        CHECK(posix_spawn_file_actions_destroy(&actions) == 0);
        CHECK(posix_spawnattr_destroy(&attr) == 0);
        errno = 0;
        CHECK(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
        errno = 0;
        CHECK(tcgetsid(0) == -1 && errno == ENOTTY);
    }
    return 0;
}

static int spawn_terminal_actions(void) {
    pid_t parent = fork();
    CHECK(parent >= 0);
    if (parent == 0) _exit(terminal_spawn_parent());
    int status;
    CHECK(waitpid(parent, &status, 0) == parent && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
    say("posix-tty: child terminal actions ok\n");
    return 0;
}

/* The survivor receives permission to inspect only after the outer
 * process has reaped the leader. Pipes establish both dependencies. */
static int departed_leader(void) {
    int ready[2], go[2], result[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0 && pipe(result) == 0);
    pid_t leader_pid = fork();
    CHECK(leader_pid >= 0);
    if (leader_pid == 0) {
        if (setsid() != getpid()) _exit(111);
        int fd = open("/dev/console", O_RDWR);
        if (fd < 0 || open("/dev/tty", O_RDWR) < 0) _exit(112);
        int installed[2];
        if (pipe(installed) != 0) _exit(136);
        pid_t survivor = fork();
        if (survivor < 0) _exit(113);
        if (survivor == 0) {
            hups = 0;
            if (signal(SIGHUP, on_hup) == SIG_ERR || write(installed[1], "i", 1) != 1) _exit(137);
            char byte;
            if (write(ready[1], "r", 1) != 1 || read(go[0], &byte, 1) != 1) _exit(114);
            errno = 0;
            int ok = open("/dev/tty", O_RDWR) == -1 && errno == ENXIO;
            errno = 0;
            ok &= tcgetsid(fd) == -1 && errno == ENOTTY;
            ok &= hups == 1;
            if (write(result[1], ok ? "y" : "n", 1) != 1) _exit(115);
            _exit(0);
        }
        char installed_byte;
        if (read(installed[0], &installed_byte, 1) != 1) _exit(138);
        _exit(0);
    }
    char byte;
    CHECK(read(ready[0], &byte, 1) == 1 && byte == 'r');
    int status;
    CHECK(waitpid(leader_pid, &status, 0) == leader_pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(write(go[1], "g", 1) == 1);
    CHECK(read(result[0], &byte, 1) == 1 && byte == 'y');
    for (int i = 0; i < 2; ++i) {
        CHECK(close(ready[i]) == 0 && close(go[i]) == 0 && close(result[i]) == 0);
    }
    say("posix-tty: departed leader ok\n");
    return 0;
}

/* A session whose leader ends while sixteen members of its foreground group
 * are stopped: the terminal sends SIGHUP and then SIGCONT to the group, and
 * the process service continues every stopped member (a process control, a
 * report to the parent and a SIGCHLD each). Each member catches SIGHUP,
 * stops itself and, once continued, finds the SIGHUP it was sent. */
static int departed_stopped(void) {
    enum { MEMBERS = 16 };
    int result[2];
    CHECK(pipe(result) == 0);
    pid_t leader_pid = fork();
    CHECK(leader_pid >= 0);
    if (leader_pid == 0) {
        if (setsid() != getpid()) _exit(161);
        if (open("/dev/console", O_RDWR) < 0 || open("/dev/tty", O_RDWR) < 0) _exit(162);
        pid_t members[MEMBERS];
        for (int i = 0; i < MEMBERS; ++i) {
            members[i] = fork();
            if (members[i] < 0) _exit(163);
            if (members[i] == 0) {
                hups = 0;
                if (signal(SIGHUP, on_hup) == SIG_ERR) _exit(164);
                if (kill(getpid(), SIGSTOP) != 0) _exit(165);
                for (int waited = 0; hups == 0 && waited < 2000; ++waited) pause_ms(1);
                if (write(result[1], hups == 1 ? "y" : "n", 1) != 1) _exit(166);
                _exit(0);
            }
        }
        for (int i = 0; i < MEMBERS; ++i) {
            int status;
            if (waitpid(members[i], &status, WUNTRACED) != members[i] || !WIFSTOPPED(status)) _exit(167);
        }
        _exit(0);
    }
    int status;
    CHECK(waitpid(leader_pid, &status, 0) == leader_pid && WIFEXITED(status));
    if (WEXITSTATUS(status) != 0) say("posix-tty: stopped group leader status %d\n", WEXITSTATUS(status));
    CHECK(WEXITSTATUS(status) == 0);
    for (int i = 0; i < MEMBERS; ++i) {
        char byte;
        CHECK(read(result[0], &byte, 1) == 1 && byte == 'y');
    }
    CHECK(close(result[0]) == 0 && close(result[1]) == 0);
    say("posix-tty: departed stopped group ok\n");
    return 0;
}

/* The role "spawned": `first` is the descriptor the parent left open,
 * `second` the one a file action opened; both are the terminal. */
static int spawned(int first, int second) {
    struct termios t;
    for (int fd = first; fd != -1; fd = fd == first ? second : -1) {
        if (isatty(fd) != 1) return 41;
        char *name = ttyname(fd);
        if (name == NULL || strcmp(name, "/dev/console") != 0) return 42;
        if (tcgetattr(fd, &t) != 0 || t.c_cc[VMIN] != 9) return 43;
    }
    t.c_cc[VMIN] = 11;
    if (tcsetattr(second, TCSANOW, &t) != 0) return 44;
    if (!PUT(first, "posix-tty: spawned child wrote through the inherited descriptor\n")) return 45;
    if (!PUT(second, "posix-tty: spawned child wrote through the descriptor of a file action\n")) return 46;
    return 0;
}

#include "clones.c"

#include "jump.c"

/* The role "run". */
static int run(void) {
    say("posix-tty: begin\n");
    struct termios saved;
    int status;
    if ((status = clone_shares()) != 0) return status;
    if ((status = identity()) != 0) return status;
    if ((status = errors()) != 0) return status;
    if ((status = settings(&saved)) != 0) return status;
    if ((status = raw_and_canonical(&saved)) != 0) return status;
    if ((status = flushing(&saved)) != 0) return status;
    if ((status = output()) != 0) return status;
    if ((status = names(&saved)) != 0) return status;
    if ((status = sigjump()) != 0) return status;
    if ((status = spawn_terminal_actions()) != 0) return status;
    if ((status = sessions()) != 0) return status;
    if ((status = departed_leader()) != 0) return status;
    if ((status = departed_stopped()) != 0) return status;
    say("posix-tty: ok\n");
    return 0;
}

#ifdef STAFETO_QUIET_CONTROL
#include "quiet.c"
#endif

int main(int argc, char **argv) {
#ifdef STAFETO_QUIET_CONTROL
    if (argc == 2 && strcmp(argv[1], "quiet-run") == 0) return quiet_run();
    if (argc == 1) {
        char *args[] = {"posix-tty", "quiet-run", NULL};
        char *env[] = {NULL};
        pid_t pid;
        CHECK(posix_spawn(&pid, "/bin/posix-tty", NULL, NULL, args, env) == 0);
        int status;
        CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
        return WEXITSTATUS(status);
    }
#endif
    if (argc == 4 && strcmp(argv[1], "terminal-child") == 0) return terminal_child(atoi(argv[2]), atoi(argv[3]), 1);
    if (argc == 4 && strcmp(argv[1], "terminal-exec") == 0) return terminal_child(atoi(argv[2]), atoi(argv[3]), 0);
    if (argc == 4 && strcmp(argv[1], "spawned") == 0) return spawned(atoi(argv[2]), atoi(argv[3]));
    if (argc == 2 && strcmp(argv[1], "nothing") == 0) return 0;
    if (argc == 2 && strcmp(argv[1], "run") == 0) return run();
    if (argc == 2 && strcmp(argv[1], "noop") == 0) return 0;
    if (argc == 2 && strcmp(argv[1], "after-exec") == 0) return jump_after_exec();
    char *args[] = {"posix-tty", "run", NULL};
    char *no_environment[] = {NULL};
    pid_t child;
    int error = posix_spawn(&child, "/bin/posix-tty", NULL, NULL, args, no_environment);
    if (error != 0) { say("posix-tty: launcher spawn error %d\n", error); tcdrain(1); return 10; }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 11;
    return WEXITSTATUS(status);
}
