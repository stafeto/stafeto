/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* A write whose reader ends: EPIPE and SIGPIPE whatever the size, before the call, while the
 * writer sleeps and between the parts of one write; and what a reader gets whose writer ends. */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum kind { PIPE, FIFO, PAIR };

#define FIFO_PATH "/tmp/fdx-epipe-fifo"
#define BIG 200000

static char data[BIG];
static volatile sig_atomic_t signals;

static void count(int number) { (void)number, signals++; }

static void handle(void (*handler)(int)) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handler;
    sigaction(SIGPIPE, &action, NULL);
}

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000};
    nanosleep(&t, NULL);
}

/* ends[0] reads, ends[1] writes. */
static int open_ends(enum kind kind, int ends[2]) {
    if (kind == PIPE) return pipe(ends);
    if (kind == PAIR) return socketpair(AF_UNIX, SOCK_STREAM, 0, ends);
    unlink(FIFO_PATH);
    if (mkfifo(FIFO_PATH, 0600)) return -1;
    ends[0] = open(FIFO_PATH, O_RDONLY | O_NONBLOCK);
    ends[1] = ends[0] < 0 ? -1 : open(FIFO_PATH, O_WRONLY);
    if (ends[1] < 0) return -1;
    return fcntl(ends[0], F_SETFL, 0);
}

static void nonblock(int fd, int on) {
    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, on ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
}

static void fill(int fd) {
    nonblock(fd, 1);
    while (write(fd, data, 512) > 0) {
    }
    while (write(fd, data, 1) > 0) {
    }
    nonblock(fd, 0);
}

/* A child that holds the read end, takes `take` bytes after 200 ms and ends. The caller keeps
 * the write end alone. */
static pid_t reader(int ends[2], size_t take) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        static char sink[4096];
        close(ends[1]);
        pause_ms(200);
        if (take && read(ends[0], sink, take < sizeof sink ? take : sizeof sink) < 0) _exit(1);
        _exit(0);
    }
    close(ends[0]);
    return child;
}

static void outcome(const char *name, ssize_t result, int error) {
    const char *what = result >= 0 ? "written" : error == EPIPE ? "EPIPE" : error == EBUSY ? "EBUSY"
                       : error == ECONNRESET ? "ECONNRESET" : "other";
    printf("%s: %s%s\n", name, what, signals ? "+SIGPIPE" : "");
    fflush(stdout);
}

static ssize_t put(int fd, size_t size, int vector) {
    if (!vector) return write(fd, data, size);
    struct iovec iov[3] = {{data, size / 3}, {data, size / 3}, {data, size - 2 * (size / 3)}};
    return writev(fd, iov, 3);
}

/* The reader ends before the call (`asleep` 0), or while the writer sleeps on a full pipe. */
static void ends(const char *name, enum kind kind, size_t size, int asleep, int vector) {
    int fd[2];
    if (open_ends(kind, fd)) {
        printf("%s: no pipe\n", name);
        return;
    }
    signals = 0;
    pid_t child = -1;
    if (asleep) {
        fill(fd[1]);
        child = reader(fd, 0);
    } else {
        close(fd[0]);
    }
    errno = 0;
    ssize_t result = put(fd[1], size, vector);
    outcome(name, result, errno);
    close(fd[1]);
    if (child > 0) waitpid(child, NULL, 0);
}

/* O_NONBLOCK with a full pipe and no reader. */
static void nonblocking(void) {
    int fd[2];
    if (pipe(fd)) return;
    signals = 0;
    fill(fd[1]);
    nonblock(fd[1], 1);
    close(fd[0]);
    errno = 0;
    ssize_t result = write(fd[1], data, 4096);
    outcome("epipe.nonblock-full", result, errno);
    close(fd[1]);
}

/* One write of 200 000 bytes: the reader takes 1000 bytes and ends between its parts. */
static void parts(const char *name, int vector) {
    int fd[2];
    if (pipe(fd)) return;
    signals = 0;
    pid_t child = reader(fd, 1000);
    ssize_t first = put(fd[1], BIG, vector);
    waitpid(child, NULL, 0);
    errno = 0;
    ssize_t second = write(fd[1], data, 4096);
    int error = errno;
    printf("%s: %s then %s%s\n", name, first > 0 && first < BIG ? "partial" : "whole-or-nothing",
           second < 0 && error == EPIPE ? "EPIPE" : "other", signals ? "+SIGPIPE" : "");
    fflush(stdout);
    close(fd[1]);
}

/* The default action of SIGPIPE ends a writer that sleeps. */
static void default_action(void) {
    int fd[2], status = 0;
    if (pipe(fd)) return;
    fill(fd[1]);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        handle(SIG_DFL);
        close(fd[0]);
        _exit(write(fd[1], data, 4096) < 0 ? 2 : 3);
    }
    pause_ms(200);
    close(fd[0]);
    close(fd[1]);
    waitpid(child, &status, 0);
    row("epipe.default-action", WIFSIGNALED(status) && WTERMSIG(status) == SIGPIPE);
}

/* A writer killed while it sleeps in one write: the reader gets what the pipe took, then the
 * end of the file. */
static void writer_killed(void) {
    int fd[2];
    if (pipe(fd)) return;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        close(fd[0]);
        _exit(write(fd[1], data, BIG) < 0);
    }
    close(fd[1]);
    pause_ms(200);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    static char got[4096];
    size_t total = 0;
    int same = 1;
    ssize_t n;
    while ((n = read(fd[0], got, sizeof got)) > 0) {
        same = same && total + (size_t)n <= BIG && memcmp(got, data + total, (size_t)n) == 0;
        total += (size_t)n;
    }
    row("epipe.writer-killed", n == 0 && total > 0 && same);
    close(fd[0]);
}

/* A writer that writes 16 KiB and ends, while the reader sleeps before the first byte. */
static void writer_ends(void) {
    int fd[2];
    if (pipe(fd)) return;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        close(fd[0]);
        pause_ms(200);
        for (int i = 0; i < 4; i++)
            if (write(fd[1], data + 4096 * i, 4096) != 4096) _exit(1);
        _exit(0);
    }
    close(fd[1]);
    static char got[4096];
    size_t total = 0;
    int same = 1;
    ssize_t n;
    while ((n = read(fd[0], got, sizeof got)) > 0) {
        same = same && total + (size_t)n <= 16384 && memcmp(got, data + total, (size_t)n) == 0;
        total += (size_t)n;
    }
    waitpid(child, NULL, 0);
    row("epipe.writer-ended", n == 0 && total == 16384 && same);
    close(fd[0]);
}

/* A System V queue removed under a sleeping receiver: EIDRM, the same end of a wait. */
static void queue_removed(void) {
    struct {
        long type;
        char text[8];
    } message;
    int id = msgget(IPC_PRIVATE, 0600);
    if (id < 0) {
        printf("epipe.queue-removed: no queue\n");
        return;
    }
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        pause_ms(200);
        _exit(msgctl(id, IPC_RMID, NULL) != 0);
    }
    errno = 0;
    ssize_t n = msgrcv(id, &message, sizeof message.text, 0, 0);
    printf("epipe.queue-removed: %s\n", n < 0 && errno == EIDRM ? "EIDRM" : n < 0 && errno == EBUSY ? "EBUSY" : "other");
    fflush(stdout);
    waitpid(child, NULL, 0);
}

void fdx_epipe(void) {
    for (size_t i = 0; i < sizeof data; i++) data[i] = (char)(i * 7 + (i >> 9));
    handle(count);
    ends("epipe.before-512", PIPE, 512, 0, 0);
    ends("epipe.before-4096", PIPE, 4096, 0, 0);
    ends("epipe.before-65536", PIPE, 65536, 0, 0);
    ends("epipe.asleep-512", PIPE, 512, 1, 0);
    ends("epipe.asleep-800", PIPE, 800, 1, 0);
    ends("epipe.asleep-801", PIPE, 801, 1, 0);
    ends("epipe.asleep-4096", PIPE, 4096, 1, 0);
    ends("epipe.asleep-65536", PIPE, 65536, 1, 0);
    ends("epipe.asleep-writev", PIPE, 4500, 1, 1);
    nonblocking();
    ends("epipe.fifo-512", FIFO, 512, 1, 0);
    ends("epipe.fifo-4096", FIFO, 4096, 1, 0);
    ends("epipe.socketpair-512", PAIR, 512, 1, 0);
    ends("epipe.socketpair-4096", PAIR, 4096, 1, 0);
    ends("epipe.socketpair-writev", PAIR, 4500, 1, 1);
    parts("epipe.between-parts", 0);
    parts("epipe.between-parts-writev", 1);
    handle(SIG_IGN);
    signals = 0;
    ends("epipe.ignored-4096", PIPE, 4096, 1, 0);
    handle(count);
    default_action();
    writer_killed();
    writer_ends();
    queue_removed();
    handle(SIG_DFL);
    unlink(FIFO_PATH);
}
