/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* SO_PEERCRED on local sockets: the credentials of the peer as they were when the socket
 * connected, listened or was made by socketpair. */

#include "fdx.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* The snapshot of `fd`, and whether the call went through with a whole struct ucred. */
static int cred_of(int fd, struct ucred *c) {
    socklen_t len = sizeof *c;
    memset(c, 0x5a, sizeof *c);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, c, &len) == 0 && len == sizeof *c;
}

/* Whether `c` names `pid` with this process's effective ids. */
static int is_pid(const struct ucred *c, pid_t pid) {
    return c->pid == pid && c->uid == geteuid() && c->gid == getegid();
}

/* The credentials of a socket that has none. */
static int is_none(const struct ucred *c) {
    return c->pid == 0 && c->uid == (uid_t)-1 && c->gid == (gid_t)-1;
}

static void path_of(struct sockaddr_un *a) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    snprintf(a->sun_path, sizeof a->sun_path, "/tmp/fdx-%d.sock", (int)getpid());
}

/* A listening socket at a path of /tmp. */
static int listener(struct sockaddr_un *a) {
    path_of(a);
    unlink(a->sun_path);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (l < 0 || bind(l, (struct sockaddr *)a, sizeof *a) < 0 || listen(l, 2) < 0) return -1;
    return l;
}

static int connected(const struct sockaddr_un *a) {
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    if (c < 0 || connect(c, (const struct sockaddr *)a, sizeof *a) < 0) return -1;
    return c;
}

/* The child that connects to `a`, runs `after` on the connected socket and ends. */
static pid_t connector(const struct sockaddr_un *a, void (*after)(int)) {
    pid_t pid = fork();
    if (pid == 0) {
        int c = connected(a);
        if (c < 0) _exit(1);
        after(c);
        char b;
        (void)!read(c, &b, 1); /* until the parent is done */
        _exit(0);
    }
    return pid;
}

static void say_ready(int c) { (void)!write(c, "x", 1); }

/* The acceptor sees the pid of the connector, and the ids it has. */
static void accept_sees_connector(void) {
    struct sockaddr_un a;
    int l = listener(&a), ok = 0;
    pid_t pid = l < 0 ? -1 : connector(&a, say_ready);
    if (pid > 0) {
        int s = accept(l, NULL, NULL);
        char b;
        struct ucred c;
        if (s >= 0 && read(s, &b, 1) == 1 && cred_of(s, &c)) ok = is_pid(&c, pid);
        if (s >= 0) {
            (void)!write(s, "x", 1);
            close(s);
        }
        waitpid(pid, NULL, 0);
    }
    row("peercred.accept-sees-connector", ok);
    if (l >= 0) {
        close(l);
        unlink(a.sun_path);
    }
}

/* The connector sees the pid of the listener, which it had when it listened. */
static void tell_listener(int c) {
    struct ucred cr;
    char b = cred_of(c, &cr) && cr.pid == getppid() && cr.uid == geteuid() && cr.gid == getegid() ? 'y' : 'n';
    (void)!write(c, &b, 1);
}

static void connect_sees_listener(void) {
    struct sockaddr_un a;
    int l = listener(&a), ok = 0;
    pid_t pid = l < 0 ? -1 : connector(&a, tell_listener);
    if (pid > 0) {
        int s = accept(l, NULL, NULL);
        char b = 0;
        if (s >= 0 && read(s, &b, 1) == 1) ok = b == 'y';
        if (s >= 0) {
            (void)!write(s, "x", 1);
            close(s);
        }
        waitpid(pid, NULL, 0);
    }
    row("peercred.connect-sees-listener", ok);
    if (l >= 0) {
        close(l);
        unlink(a.sun_path);
    }
}

/* The connector gives up its ids after the connect: the acceptor still sees the ones it had. */
static void lower_ids(int c) {
    char b = setgid(1000) == 0 && setuid(1000) == 0 ? 'x' : 'f';
    (void)!write(c, &b, 1);
}

static void after_setuid(void) {
    struct sockaddr_un a;
    int l = listener(&a), ok = 0;
    pid_t pid = l < 0 ? -1 : connector(&a, lower_ids);
    if (pid > 0) {
        int s = accept(l, NULL, NULL);
        char b = 0;
        struct ucred c;
        if (s >= 0 && read(s, &b, 1) == 1 && b == 'x' && cred_of(s, &c)) ok = is_pid(&c, pid);
        if (s >= 0) {
            (void)!write(s, "x", 1);
            close(s);
        }
        waitpid(pid, NULL, 0);
    }
    row("peercred.after-setuid", ok);
    if (l >= 0) {
        close(l);
        unlink(a.sun_path);
    }
}

static void pair(void) {
    int sv[2], ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        struct ucred x, y;
        ok = cred_of(sv[0], &x) && cred_of(sv[1], &y) && is_pid(&x, getpid()) && is_pid(&y, getpid());
        close(sv[0]);
        close(sv[1]);
    }
    row("peercred.pair", ok);
}

/* A socket passed to a third process answers what it answered. */
static void passed_socket(void) {
    int sv[2], ctl[2], ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, ctl) != 0) {
        row("peercred.passed-socket", 0);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(sv[0]);
        close(sv[1]);
        close(ctl[0]);
        char b;
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } u;
        struct iovec iov = {&b, 1};
        struct msghdr m;
        memset(&m, 0, sizeof m);
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = u.buf;
        m.msg_controllen = sizeof u.buf;
        char answer = 'n';
        if (recvmsg(ctl[1], &m, 0) == 1) {
            struct cmsghdr *h = CMSG_FIRSTHDR(&m);
            if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS) {
                int fd;
                memcpy(&fd, CMSG_DATA(h), sizeof fd);
                struct ucred c;
                if (cred_of(fd, &c) && c.pid == getppid() && c.uid == geteuid() && c.gid == getegid())
                    answer = 'y';
            }
        }
        (void)!write(ctl[1], &answer, 1);
        _exit(0);
    }
    if (pid > 0) {
        union {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } u;
        char b = 'x';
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
        memcpy(CMSG_DATA(h), &sv[0], sizeof(int));
        char answer = 0;
        if (sendmsg(ctl[0], &m, 0) == 1 && read(ctl[0], &answer, 1) == 1) ok = answer == 'y';
        waitpid(pid, NULL, 0);
    }
    close(sv[0]);
    close(sv[1]);
    close(ctl[0]);
    close(ctl[1]);
    row("peercred.passed-socket", ok);
}

/* A socket that never connected, listened or was paired has no snapshot. */
static void unconnected(void) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0), ok = 0;
    struct ucred c;
    if (s >= 0) {
        ok = cred_of(s, &c) && is_none(&c);
        close(s);
    }
    row("peercred.unconnected", ok);
}

/* A TCP socket on the loopback, whichever end, has none either. */
static void inet(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0), c = -1, s = -1, ok = 0;
    struct sockaddr_in a;
    socklen_t n = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (l >= 0 && bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 2) == 0 &&
        getsockname(l, (struct sockaddr *)&a, &n) == 0) {
        c = socket(AF_INET, SOCK_STREAM, 0);
        if (c >= 0 && connect(c, (struct sockaddr *)&a, sizeof a) == 0) s = accept(l, NULL, NULL);
    }
    if (s >= 0) {
        struct ucred x, y;
        ok = cred_of(c, &x) && cred_of(s, &y) && is_none(&x) && is_none(&y);
    }
    for (int i = 0; i < 3; i++) {
        int f = i == 0 ? l : i == 1 ? c : s;
        if (f >= 0) close(f);
    }
    row("peercred.inet", ok);
}

void fdx_peercred(void) {
    pair();
    accept_sees_connector();
    connect_sees_listener();
    after_setuid();
    passed_socket();
    unconnected();
    inet();
}
