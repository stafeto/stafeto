/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* SCM_RIGHTS with the descriptions of the file service of RAM (files, directories, `shm_open`
 * files) and with the kinds that do not go: the receiver is a child process, so that its session
 * with the services is another one. The rows judge what the receiver can do with what it got and
 * what the sender can still do. */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef ETOOMANYREFS
#define ETOOMANYREFS 109
#endif

#define FILE_A "/tmp/fdx-scm-a"
#define SHM_NAME "/fdx-scm-shm"

static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&t, NULL);
}

/* One byte with the descriptors `fds` in one message: the result of sendmsg. */
static int send_many(int s, const int *fds, int n) {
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
    memcpy(CMSG_DATA(h), fds, n * sizeof(int));
    return (int)sendmsg(s, &m, 0);
}

static int send_one(int s, int fd) { return send_many(s, &fd, 1); }

/* Receives one message (waits for it): the number of descriptors in `out` (at most `max`), or -1. */
static int receive(int s, int *out, int max) {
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
    if (recvmsg(s, &m, 0) != 1 || (m.msg_flags & MSG_CTRUNC)) return -1;
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    if (!h || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) return -1;
    int count = (int)((h->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    if (count > max) return -1;
    memcpy(out, CMSG_DATA(h), count * sizeof(int));
    return count;
}

/* The file with ten bytes "0123456789" open for reading and writing. */
static int make_file(void) {
    int fd = open(FILE_A, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0 && write(fd, "0123456789", 10) != 10) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Closes every descriptor of the row that is open: a row leaves nothing to the next one. */
static void close_all(const int *fds, int n) {
    for (int i = 0; i < n; i++)
        if (fds[i] >= 0) close(fds[i]);
}

static int wait_ok(pid_t pid) {
    int status = 0;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void wait_byte(int fd) {
    char c;
    if (read(fd, &c, 1) != 1) _exit(60);
}

static void tell(int fd) {
    if (write(fd, "g", 1) != 1) _exit(61);
}

/* The receiver reads and writes through the description it got, and the offset is the sender's:
 * the child reads three bytes and writes two, and the sender, which kept its descriptor, finds
 * the offset after them. */
static void ram_file(void) {
    int sv[2] = {-1, -1}, go[2] = {-1, -1}, done[2] = {-1, -1}, ok = 0;
    int fd = make_file();
    if (fd >= 0 && lseek(fd, 2, SEEK_SET) == 2 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 &&
        pipe(go) == 0 && pipe(done) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            int got[2];
            wait_byte(go[0]);
            if (receive(sv[1], got, 2) != 1) _exit(1);
            char buf[3];
            if (read(got[0], buf, 3) != 3 || memcmp(buf, "234", 3) != 0) _exit(2);
            if (write(got[0], "AB", 2) != 2) _exit(3);
            if ((fcntl(got[0], F_GETFL) & O_ACCMODE) != O_RDWR) _exit(4);
            tell(done[1]);
            _exit(0);
        }
        if (pid > 0) {
            char c;
            char all[11] = {0};
            ok = send_one(sv[0], fd) == 1;
            tell(go[1]);
            ok = ok && read(done[0], &c, 1) == 1 && wait_ok(pid);
            ok = ok && lseek(fd, 0, SEEK_CUR) == 7 && pread(fd, all, 10, 0) == 10 &&
                 memcmp(all, "01234AB789", 10) == 0;
        }
    }
    if (fd >= 0) close(fd);
    close_all(sv, 2);
    close_all(go, 2);
    close_all(done, 2);
    unlink(FILE_A);
    row("scm.ram-file", ok);
}

/* The receiver changes its directory to the one it got, and finds a file there by a relative name. */
static void ram_dir(void) {
    int sv[2] = {-1, -1}, go[2] = {-1, -1}, ok = 0;
    int file = make_file();
    int dir = open("/tmp", O_RDONLY | O_DIRECTORY);
    if (file >= 0 && dir >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(go) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            int got[2];
            char cwd[64], buf[2];
            wait_byte(go[0]);
            if (receive(sv[1], got, 2) != 1) _exit(1);
            if (fchdir(got[0]) != 0) _exit(2);
            if (!getcwd(cwd, sizeof cwd) || strcmp(cwd, "/tmp") != 0) _exit(3);
            int f = open("fdx-scm-a", O_RDONLY);
            if (f < 0 || read(f, buf, 2) != 2 || memcmp(buf, "01", 2) != 0) _exit(4);
            int at = openat(got[0], "fdx-scm-a", O_RDONLY);
            if (at < 0) _exit(5);
            _exit(0);
        }
        if (pid > 0) {
            ok = send_one(sv[0], dir) == 1;
            tell(go[1]);
            ok = ok && wait_ok(pid);
        }
    }
    if (file >= 0) close(file);
    if (dir >= 0) close(dir);
    close_all(sv, 2);
    close_all(go, 2);
    unlink(FILE_A);
    row("scm.ram-dir", ok);
}

/* A `shm_open` file goes to the receiver, which maps it shared; a write there is seen by the sender. */
static void shm_open_map(void) {
    int sv[2] = {-1, -1}, go[2] = {-1, -1}, done[2] = {-1, -1}, ok = 0;
    int fd = shm_open(SHM_NAME, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd >= 0 && ftruncate(fd, 4096) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 &&
        pipe(go) == 0 && pipe(done) == 0) {
        char *mine = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        pid_t pid = mine == MAP_FAILED ? -1 : fork();
        if (pid == 0) {
            int got[2];
            wait_byte(go[0]);
            if (receive(sv[1], got, 2) != 1) _exit(1);
            struct stat st;
            if (fstat(got[0], &st) != 0 || st.st_size != 4096) _exit(2);
            char *theirs = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, got[0], 0);
            if (theirs == MAP_FAILED) _exit(3);
            theirs[100] = 'Q';
            tell(done[1]);
            _exit(0);
        }
        if (pid > 0) {
            char c;
            ok = send_one(sv[0], fd) == 1;
            tell(go[1]);
            ok = ok && read(done[0], &c, 1) == 1 && wait_ok(pid) && mine[100] == 'Q';
            munmap(mine, 4096);
        }
    }
    if (fd >= 0) close(fd);
    close_all(sv, 2);
    close_all(go, 2);
    close_all(done, 2);
    shm_unlink(SHM_NAME);
    row("scm.shm-open-map", ok);
}

/* The sender closes its descriptor before the receipt: the description lives in the message. */
static void ram_closed_in_flight(void) {
    int sv[2] = {-1, -1}, go[2] = {-1, -1}, ok = 0;
    int fd = make_file();
    if (fd >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(go) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            int got[2];
            char buf[10];
            wait_byte(go[0]);
            if (receive(sv[1], got, 2) != 1) _exit(1);
            if (lseek(got[0], 0, SEEK_SET) != 0 || read(got[0], buf, 10) != 10 ||
                memcmp(buf, "0123456789", 10) != 0)
                _exit(2);
            _exit(0);
        }
        if (pid > 0) {
            ok = send_one(sv[0], fd) == 1;
            close(fd);
            fd = -1;
            tell(go[1]);
            ok = ok && wait_ok(pid);
        }
    }
    if (fd >= 0) close(fd);
    close_all(sv, 2);
    close_all(go, 2);
    unlink(FILE_A);
    row("scm.ram-closed-in-flight", ok);
}

/* The receiver closes its socket without receiving: the description in flight is closed, and the
 * flock it held is released (another description of the file takes it, within 10 s). */
static void ram_receiver_gone(void) {
    int sv[2] = {-1, -1}, ok = 0;
    int fd = make_file();
    int other = open(FILE_A, O_RDWR);
    if (fd >= 0 && other >= 0 && flock(fd, LOCK_EX) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        ok = send_one(sv[0], fd) == 1;
        close(fd);
        fd = -1;
        /* In flight the description holds the lock. */
        ok = ok && flock(other, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK;
        close(sv[1]);
        sv[1] = -1;
        int freed = 0;
        for (int i = 0; ok && i < 2000 && !freed; i++) {
            freed = flock(other, LOCK_EX | LOCK_NB) == 0;
            if (!freed) pause_ms(5);
        }
        ok = ok && freed;
    }
    close_all(sv, 2);
    if (fd >= 0) close(fd);
    if (other >= 0) close(other);
    unlink(FILE_A);
    row("scm.ram-receiver-gone", ok);
}

/* A pipe, a memfd, a file of the file service of RAM and a socket in one message. */
static void mixed_kinds(void) {
    int sv[2] = {-1, -1}, go[2] = {-1, -1}, done[2] = {-1, -1}, ok = 0;
    int p[2] = {-1, -1}, pair[2] = {-1, -1};
    int file = make_file();
    int mem = memfd_create("fdx-scm", 0);
    if (file >= 0 && mem >= 0 && pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 &&
        socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0 && pipe(go) == 0 && pipe(done) == 0 &&
        write(mem, "memfd", 5) == 5 && write(p[1], "pipe", 4) == 4) {
        pid_t pid = fork();
        if (pid == 0) {
            int got[8];
            char buf[16];
            wait_byte(go[0]);
            if (receive(sv[1], got, 8) != 4) _exit(1);
            if (read(got[0], buf, 4) != 4 || memcmp(buf, "pipe", 4) != 0) _exit(2);
            if (pread(got[1], buf, 5, 0) != 5 || memcmp(buf, "memfd", 5) != 0) _exit(3);
            if (pread(got[2], buf, 10, 0) != 10 || memcmp(buf, "0123456789", 10) != 0) _exit(4);
            if (write(got[3], "sock", 4) != 4) _exit(5);
            tell(done[1]);
            _exit(0);
        }
        if (pid > 0) {
            int all[4] = {p[0], mem, file, pair[1]};
            char c, buf[4];
            ok = send_many(sv[0], all, 4) == 1;
            tell(go[1]);
            ok = ok && read(done[0], &c, 1) == 1 && wait_ok(pid) && read(pair[0], buf, 4) == 4 &&
                 memcmp(buf, "sock", 4) == 0;
        }
    }
    close_all(sv, 2);
    close_all(go, 2);
    close_all(done, 2);
    close_all(p, 2);
    close_all(pair, 2);
    if (mem >= 0) close(mem);
    if (file >= 0) close(file);
    unlink(FILE_A);
    row("scm.mixed-kinds", ok);
}

/* Departure: the guest takes four passes in a message, and the fifth description of the file
 * service of RAM is ETOOMANYREFS; Linux takes them. */
static void too_many_passes(void) {
    int sv[2], ok = 0;
    int fd = make_file();
    if (fd >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        int five[5] = {fd, fd, fd, fd, fd};
        ok = send_many(sv[0], five, 4) == 1 && send_many(sv[0], five, 5) == -1 && errno == ETOOMANYREFS;
        close(sv[0]);
        close(sv[1]);
    }
    if (fd >= 0) close(fd);
    unlink(FILE_A);
    row("scm.too-many-passes", ok);
}

static int refused(int fd) {
    int sv[2], ok = 0;
    if (fd >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        ok = send_one(sv[0], fd) == -1 && errno == EOPNOTSUPP;
        close(sv[0]);
        close(sv[1]);
    }
    return ok;
}

/* Departure: a terminal, a FIFO and an epoll set stay with the library of the process and the
 * services of their own: EOPNOTSUPP in the guest, passed on Linux. */
static void tty_eopnotsupp(void) {
    /* The master of a pty pair: the terminal service holds it, so the guest refuses it. */
    int fd = posix_openpt(O_RDWR | O_NOCTTY);
    if (fd >= 0 && (grantpt(fd) != 0 || unlockpt(fd) != 0)) {
        close(fd);
        fd = -1;
    }
    row("scm.tty-eopnotsupp", refused(fd));
    if (fd >= 0) close(fd);
}

static void fifo_eopnotsupp(void) {
    unlink("/tmp/fdx-scm-fifo");
    int fd = mkfifo("/tmp/fdx-scm-fifo", 0600) == 0 ? open("/tmp/fdx-scm-fifo", O_RDONLY | O_NONBLOCK) : -1;
    row("scm.fifo-eopnotsupp", refused(fd));
    if (fd >= 0) close(fd);
    unlink("/tmp/fdx-scm-fifo");
}

static void epoll_eopnotsupp(void) {
    int fd = epoll_create1(0);
    row("scm.epoll-eopnotsupp", refused(fd));
    if (fd >= 0) close(fd);
}

/* Departure: a socket sent over its own peer would hold a message that carries it, a cycle that
 * Linux collects as garbage when the sockets close; the guest refuses it at the send. */
static void socket_cycle(void) {
    int sv[2], ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        ok = send_one(sv[0], sv[1]) == -1 && errno == ETOOMANYREFS;
        close(sv[0]);
        close(sv[1]);
    }
    row("scm.socket-cycle", ok);
}

/* The header after `h` in the control of `m`, or NULL: CMSG_NXTHDR written out, since the macro of
 * relibc compares a size with a difference and the probe builds with -Werror. */
static struct cmsghdr *next_header(struct msghdr *m, struct cmsghdr *h) {
    size_t step = (h->cmsg_len + sizeof(size_t) - 1) & ~(sizeof(size_t) - 1);
    char *next = (char *)h + step;
    char *end = (char *)m->msg_control + m->msg_controllen;
    if (h->cmsg_len < sizeof(struct cmsghdr) || next + sizeof(struct cmsghdr) > end) return NULL;
    return (struct cmsghdr *)next;
}

/* A control message built by hand: `len` bytes of control, one header of `header_len` with
 * `n` descriptors from `fds`. The result of sendmsg. */
static int send_raw(int s, const int *fds, int n, size_t control_len, size_t header_len) {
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
    m.msg_controllen = control_len;
    struct cmsghdr *h = (struct cmsghdr *)u.buf;
    if (control_len >= sizeof(struct cmsghdr)) {
        h->cmsg_level = SOL_SOCKET;
        h->cmsg_type = SCM_RIGHTS;
        h->cmsg_len = header_len;
        if (n > 0) memcpy(CMSG_DATA(h), fds, n * sizeof(int));
    }
    return (int)sendmsg(s, &m, 0);
}

/* Receives one message and gives every descriptor of every SCM_RIGHTS header in `out`; the count,
 * or -1 for a failed receive. `ctrunc` tells MSG_CTRUNC. `room` is the control length given. */
static int receive_all(int s, int *out, int max, size_t room, int *ctrunc) {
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
    m.msg_controllen = room;
    if (recvmsg(s, &m, 0) != 1) return -1;
    if (ctrunc) *ctrunc = (m.msg_flags & MSG_CTRUNC) != 0;
    int total = 0;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = next_header(&m, h)) {
        if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
        int count = (int)((h->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (int i = 0; i < count && total < max; i++)
            memcpy(&out[total++], CMSG_DATA(h) + i * sizeof(int), sizeof(int));
    }
    return total;
}

/* A control message of CMSG_LEN(4), the length libwayland sends for one descriptor, with a buffer of
 * exactly that length (no padding): accepted, and the descriptor arrives. */
static void cmsg_len_unaligned(void) {
    int sv[2] = {-1, -1}, p[2] = {-1, -1}, got[4], ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0 && write(p[1], "w", 1) == 1) {
        ok = send_raw(sv[0], &p[0], 1, CMSG_LEN(sizeof(int)), CMSG_LEN(sizeof(int))) == 1;
        char c = 0;
        ok = ok && receive_all(sv[1], got, 4, CMSG_SPACE(sizeof(int)), NULL) == 1 &&
             read(got[0], &c, 1) == 1 && c == 'w';
        close(got[0]);
    }
    close_all(sv, 2);
    close_all(p, 2);
    row("scm.cmsg-len-unaligned", ok);
}

/* A control length below a header: no message in it, and the send succeeds (the byte arrives, no
 * descriptor with it). */
static void control_short(void) {
    int sv[2] = {-1, -1}, p[2] = {-1, -1}, got[4], ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0) {
        ok = send_raw(sv[0], &p[0], 1, sizeof(struct cmsghdr) - 8, 0) == 1;
        ok = ok && receive_all(sv[1], got, 4, CMSG_SPACE(sizeof(int)), NULL) == 0;
    }
    close_all(sv, 2);
    close_all(p, 2);
    row("scm.control-short", ok);
}

/* A cmsg_len past the control length is EINVAL (also a length near the top of size_t). */
static void cmsg_len_over(void) {
    int sv[2] = {-1, -1}, p[2] = {-1, -1}, ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0) {
        ok = send_raw(sv[0], &p[0], 1, CMSG_LEN(sizeof(int)), CMSG_LEN(2 * sizeof(int))) == -1 &&
             errno == EINVAL;
        ok = ok && send_raw(sv[0], &p[0], 1, CMSG_LEN(sizeof(int)), (size_t)-4) == -1 && errno == EINVAL;
        ok = ok && send_raw(sv[0], &p[0], 1, CMSG_LEN(sizeof(int)), sizeof(struct cmsghdr) - 1) == -1 &&
             errno == EINVAL;
    }
    close_all(sv, 2);
    close_all(p, 2);
    row("scm.cmsg-len-over", ok);
}

/* Two SCM_RIGHTS headers in one message: both are taken. */
static void two_headers(void) {
    int sv[2] = {-1, -1}, p[2] = {-1, -1}, q[2] = {-1, -1}, got[4] = {-1, -1, -1, -1}, ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(p) == 0 && pipe(q) == 0 &&
        write(p[1], "p", 1) == 1 && write(q[1], "q", 1) == 1) {
        union {
            char buf[2 * CMSG_SPACE(sizeof(int))];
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
        m.msg_controllen = sizeof u.buf;
        int fd[2] = {p[0], q[0]};
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        for (int i = 0; i < 2; i++) {
            h->cmsg_level = SOL_SOCKET;
            h->cmsg_type = SCM_RIGHTS;
            h->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(h), &fd[i], sizeof(int));
            h = next_header(&m, h);
        }
        ok = sendmsg(sv[0], &m, 0) == 1;
        char c1 = 0, c2 = 0;
        ok = ok && receive_all(sv[1], got, 4, sizeof u.buf, NULL) == 2 && read(got[0], &c1, 1) == 1 &&
             read(got[1], &c2, 1) == 1 && c1 == 'p' && c2 == 'q';
    }
    close_all(sv, 2);
    close_all(p, 2);
    close_all(q, 2);
    close_all(got, 4);
    row("scm.two-headers", ok);
}

/* A receive with room for one descriptor (CMSG_LEN(4) bytes: both kernels count the room as the
 * length less the header, over 4) while two arrive: MSG_CTRUNC, one descriptor, and the
 * other is closed (the write end of its pipe is gone: its reader sees the end of the file). */
static void recv_ctrunc(void) {
    int sv[2] = {-1, -1}, a[2] = {-1, -1}, b[2] = {-1, -1}, got[4] = {-1, -1, -1, -1}, ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && pipe(a) == 0 && pipe(b) == 0) {
        int two[2] = {a[1], b[1]};
        ok = send_many(sv[0], two, 2) == 1;
        /* The sender lets go of its own ends: the copies in flight hold the pipes. */
        close(a[1]);
        close(b[1]);
        a[1] = b[1] = -1;
        int ctrunc = 0;
        ok = ok && receive_all(sv[1], got, 4, CMSG_LEN(sizeof(int)), &ctrunc) == 1 && ctrunc;
        /* The second copy of the write end was closed with the truncated message: the reader of
         * its pipe sees the end of the file, within 5 s (the service lets go in steps). */
        int ended = 0;
        for (int i = 0; ok && i < 1000 && !ended; i++) {
            char c;
            int fl = fcntl(b[0], F_GETFL);
            fcntl(b[0], F_SETFL, fl | O_NONBLOCK);
            ended = read(b[0], &c, 1) == 0;
            if (!ended) pause_ms(5);
        }
        /* The first arrived: its pipe still has a writer. */
        char c;
        int fl = fcntl(a[0], F_GETFL);
        fcntl(a[0], F_SETFL, fl | O_NONBLOCK);
        ok = ok && ended && read(a[0], &c, 1) == -1 && errno == EAGAIN;
    }
    close_all(sv, 2);
    close_all(a, 2);
    close_all(b, 2);
    close_all(got, 4);
    row("scm.recv-ctrunc", ok);
}

/* The peer writes and closes: poll gives POLLIN with POLLHUP, the read gives the data, then 0. */
static void data_before_hup(void) {
    int sv[2] = {-1, -1}, ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && write(sv[0], "hello", 5) == 5) {
        close(sv[0]);
        sv[0] = -1;
        struct pollfd p = {sv[1], POLLIN, 0};
        char buf[8];
        ok = poll(&p, 1, 5000) == 1 && (p.revents & POLLIN) && (p.revents & POLLHUP);
        ok = ok && read(sv[1], buf, sizeof buf) == 5 && memcmp(buf, "hello", 5) == 0 &&
             read(sv[1], buf, sizeof buf) == 0;
    }
    close_all(sv, 2);
    row("scm.data-before-hup", ok);
}

void fdx_scm(void) {
    ram_file();
    ram_dir();
    shm_open_map();
    ram_closed_in_flight();
    ram_receiver_gone();
    mixed_kinds();
    too_many_passes();
    tty_eopnotsupp();
    fifo_eopnotsupp();
    epoll_eopnotsupp();
    socket_cycle();
    cmsg_len_unaligned();
    control_short();
    cmsg_len_over();
    two_headers();
    recv_ctrunc();
    data_before_hup();
}
