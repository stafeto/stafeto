/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The bounds of sockets with descriptions (#893): a hub and seven clients of its root send
 * descriptions to sockets whose receivers read nothing, until the bounds answer with their errno:
 * the list of 16 messages (EAGAIN), the ring of bytes (EAGAIN), the 32 descriptions in flight of a
 * root (ETOOMANYREFS) and the 32 descriptions of a session (EMFILE). The 128 of the service
 * (ENOBUFS) takes five roots, and a POSIX image has one: the host tests of the pipe service reach it. The hub (argument "hub") makes the socket the seven clients (arguments "client N") connect
 * to, and ends when each has left its file behind. The pipe service prints its counters after a
 * session ends; xtask wl-pair stress reads them with the lines below. */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLIENTS 7
#define PATH "/tmp/bounds.sock"
#define FDS 8

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

static int send_fds(int s, const int *fds, int n) {
    char byte = 'm';
    struct iovec io = {&byte, 1};
    union {
        char buf[CMSG_SPACE(FDS * sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof u);
    struct msghdr m = {0};
    m.msg_iov = &io;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = CMSG_SPACE((size_t)n * sizeof(int));
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN((size_t)n * sizeof(int));
    memcpy(CMSG_DATA(h), fds, (size_t)n * sizeof(int));
    return (int)sendmsg(s, &m, MSG_DONTWAIT | MSG_NOSIGNAL);
}

/* Makes `n` pipe read ends: descriptions to send. Returns how many. */
static int make_pipes(int *fds, int n) {
    int made = 0;
    for (; made < n; made++) {
        int p[2];
        if (pipe(p) != 0) break;
        close(p[1]);
        fds[made] = p[0];
    }
    return made;
}

static void done_file(int k) {
    char name[48];
    snprintf(name, sizeof name, "/tmp/bounds.done.%d", k);
    int f = open(name, O_CREAT | O_WRONLY, 0600);
    if (f >= 0) close(f);
}

static int client(int k) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, PATH);
    int tries = 0;
    while (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        if (++tries > 4000) {
            printf("wl-bounds: client %d: no connection, errno %d\n", k, errno);
            fflush(stdout);
            return 20;
        }
        pause_ms(5);
    }
    int fds[FDS];
    /* Two pipes: the root has 48 pipes for the hub and its seven clients. */
    int have = make_pipes(fds, 2);
    /* The hub has tried its own bounds first: its file says the room is for the clients now. */
    struct stat st;
    for (int waited = 0; stat("/tmp/bounds.go", &st) != 0 && waited < 4000; waited++) pause_ms(5);
    int sent = 0, error = 0;
    for (int i = 0; i < 6 && have == 2; i++) {
        if (send_fds(s, fds, 2) < 0) {
            error = errno;
            break;
        }
        sent++;
    }
    printf("wl-bounds: client %d: %d messages of %d descriptions in flight, then errno %d\n", k, sent, 2, error);
    fflush(stdout);
    done_file(k);
    /* The messages stay queued at the hub until it ends: this root's descriptions stay in flight. */
    pause_ms(50);
    return 0;
}

static int hub(void) {
    int result = 0;
    /* The socket the clients connect to, made first: later the hub has no description to spare. */
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, PATH);
    unlink(PATH);
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, CLIENTS) != 0) {
        printf("wl-bounds: hub: no listening socket, errno %d\n", errno);
        return 20;
    }
    /* The clients: children of the hub, so of its root, which has one share for them all. */
    for (int k = 1; k <= CLIENTS; k++) {
        char number[8];
        snprintf(number, sizeof number, "%d", k);
        char *child[] = {"wl-bounds-client", "client", number, NULL};
        char *env[] = {NULL};
        pid_t pid;
        int error = 0;
        for (int tries = 0; tries < 400; tries++) {
            error = posix_spawn(&pid, "/bin/wl-bounds-client", NULL, NULL, child, env);
            if (error != ENOENT) break;
            pause_ms(10);
        }
        if (error != 0) {
            printf("wl-bounds: hub: no client %d, error %d\n", k, error);
            result = 20;
        }
    }
    /* The list of 16 messages with descriptions: 16 messages of one, the 17th is EAGAIN. */
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) { printf("wl-bounds: hub: socketpair errno %d\n", errno); return 20; }
    int fds[FDS];
    int have = make_pipes(fds, FDS);
    if (have != FDS) { printf("wl-bounds: hub: pipes %d errno %d\n", have, errno); return 20; }
    int sent = 0, error = 0;
    for (int i = 0; i < 17; i++) {
        if (send_fds(pair[0], fds, 1) < 0) { error = errno; break; }
        sent++;
    }
    printf("wl-bounds: hub: list full after %d messages, errno %d\n", sent, error);
    if (sent != 16 || error != EAGAIN) result = 20;
    /* The share of the root: 16 of 32 are in flight; two messages of 8 fill it, the third is ETOOMANYREFS. */
    int pair2[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair2) != 0) { printf("wl-bounds: hub: socketpair errno %d\n", errno); return 20; }
    sent = 0;
    error = 0;
    for (int i = 0; i < 3; i++) {
        if (send_fds(pair2[0], fds, FDS) < 0) { error = errno; break; }
        sent++;
    }
    printf("wl-bounds: hub: share full after %d messages of %d, errno %d\n", sent, FDS, error);
    if (sent != 2 || error != ETOOMANYREFS) result = 20;
    /* The ring: bytes until EAGAIN. */
    int pair3[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair3) != 0) { printf("wl-bounds: hub: socketpair errno %d\n", errno); return 20; }
    char chunk[512];
    memset(chunk, 'x', sizeof chunk);
    long total = 0;
    error = 0;
    for (;;) {
        ssize_t n = send(pair3[0], chunk, sizeof chunk, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) { error = errno; break; }
        total += n;
        if (total > (1 << 20)) break;
    }
    printf("wl-bounds: hub: ring full after %ld bytes, errno %d\n", total, error);
    if (error != EAGAIN) result = 20;
    /* The room is the clients' now. */
    int go = open("/tmp/bounds.go", O_CREAT | O_WRONLY, 0600);
    if (go >= 0) close(go);
    fflush(stdout);
    int accepted = 0;
    int deadline = 0;
    char name[48];
    int seen = 0;
    /* The hub holds the accepted sockets and reads nothing, so what the clients send stays in flight. */
    while (seen < CLIENTS && deadline < 6000) {
        int c = accept4(l, NULL, NULL, SOCK_NONBLOCK);
        if (c >= 0) accepted++;
        seen = 0;
        for (int k = 1; k <= CLIENTS; k++) {
            snprintf(name, sizeof name, "/tmp/bounds.done.%d", k);
            struct stat st;
            if (stat(name, &st) == 0) seen++;
        }
        if (c < 0) { pause_ms(5); deadline++; }
    }
    printf("wl-bounds: hub: %d clients connected, %d finished\n", accepted, seen);
    if (seen != CLIENTS) result = 20;
    /* The descriptions of a session: eventfds until EMFILE. */
    int made = 0;
    error = 0;
    for (; made < 64; made++) {
        if (eventfd(0, 0) < 0) { error = errno; break; }
    }
    printf("wl-bounds: hub: session full after %d more descriptions, errno %d\n", made, error);
    if (error != EMFILE) result = 20;
    printf("wl-bounds: hub: %s\n", result == 0 ? "ok" : "failed");
    fflush(stdout);
    return result;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "hub") == 0) return hub();
    if (argc >= 3 && strcmp(argv[1], "client") == 0) return client(atoi(argv[2]));
    printf("wl-bounds: usage: hub | client N\n");
    return 2;
}
