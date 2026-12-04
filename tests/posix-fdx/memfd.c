/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* memfd: an anonymous file in memory (memfd_create(2)), its growth, its mappings and its seals
 * (fcntl(2) F_ADD_SEALS). */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096

/* A shared mapping of `len` bytes of the file, or NULL with errno set. */
static char *map(int fd, size_t len, int prot) {
    void *p = mmap(NULL, len, prot, MAP_SHARED, fd, 0);
    return p == MAP_FAILED ? NULL : p;
}

static int exited_ok(pid_t pid) {
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

/* Whether the child `pid` ended by `sig`. */
static int killed_by(pid_t pid, int sig) {
    int status = 0;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) &&
           WTERMSIG(status) == sig;
}

static void name_too_long(void) {
    char name[251];
    memset(name, 'n', sizeof name);
    name[250] = 0;
    int fd = memfd_create(name, 0), ok = fd == -1 && errno == EINVAL;
    name[249] = 0;
    int fine = memfd_create(name, 0);
    ok = ok && fine >= 0;
    if (fine >= 0) close(fine);
    /* A bit that is no flag is EINVAL too. */
    ok = ok && memfd_create("x", 0x4000) == -1 && errno == EINVAL;
    row("memfd.name-too-long", ok);
}

/* The size is 0, and the file is ready for reading and writing at once (poll). */
static void size_zero(void) {
    int fd = memfd_create("zero", 0), ok = 0;
    struct stat st;
    if (fd >= 0 && fstat(fd, &st) == 0) {
        struct pollfd p = {fd, POLLIN | POLLOUT, 0};
        ok = st.st_size == 0 && poll(&p, 1, 0) == 1 && p.revents == (POLLIN | POLLOUT);
    }
    if (fd >= 0) close(fd);
    row("memfd.size-zero", ok);
}

/* The child grows the file to 1 MiB and writes at 900 KiB; the parent sees the size and the byte. */
static void grow_shared(void) {
    int fd = memfd_create("grow", 0), ok = 0;
    pid_t pid = fd < 0 ? -1 : fork();
    if (pid == 0) {
        if (ftruncate(fd, 1 << 20) != 0) _exit(1);
        char *p = map(fd, 1 << 20, PROT_READ | PROT_WRITE);
        if (!p) _exit(2);
        p[900 * 1024] = 'G';
        p[(1 << 20) - 1] = 'E';
        _exit(0);
    }
    if (exited_ok(pid)) {
        struct stat st;
        char *p = map(fd, 1 << 20, PROT_READ);
        ok = fstat(fd, &st) == 0 && st.st_size == 1 << 20 && p && p[900 * 1024] == 'G' &&
             p[(1 << 20) - 1] == 'E' && p[0] == 0;
    }
    if (fd >= 0) close(fd);
    row("memfd.grow-shared", ok);
}

static int send_fd(int sock, int fd) {
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    char b = 'm';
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
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(sock, &m, 0) == 1;
}

static int recv_fd(int sock) {
    union {
        char buf[CMSG_SPACE(sizeof(int))];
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
    struct cmsghdr *h;
    int got = -1;
    if (recvmsg(sock, &m, 0) == 1 && (h = CMSG_FIRSTHDR(&m)) != NULL && h->cmsg_type == SCM_RIGHTS)
        memcpy(&got, CMSG_DATA(h), sizeof got);
    return got;
}

/* Two processes that got the file through a socket see the same pages. */
static void scm_map(void) {
    int sv[2], fd = memfd_create("scm", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, 2 * PAGE) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        char *mine = map(fd, 2 * PAGE, PROT_READ | PROT_WRITE);
        pid_t pid = fork();
        if (pid == 0) {
            /* The child's own descriptor goes first: only the received one names the file. */
            close(fd);
            int got = recv_fd(sv[1]);
            char *p = got < 0 ? NULL : map(got, 2 * PAGE, PROT_READ | PROT_WRITE);
            if (!p || p[100] != 'P') _exit(1);
            p[PAGE + 7] = 'Z';
            _exit(0);
        }
        if (mine && pid > 0) {
            mine[100] = 'P';
            ok = send_fd(sv[0], fd) && exited_ok(pid) && mine[PAGE + 7] == 'Z';
        }
        close(sv[0]);
        close(sv[1]);
    }
    if (fd >= 0) close(fd);
    row("memfd.scm-map", ok);
}

/* A mapping made before fork is the child's too, and the pages are the same. */
static void fork_map(void) {
    int fd = memfd_create("fork", 0), ok = 0;
    char *p = NULL;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) p = map(fd, PAGE, PROT_READ | PROT_WRITE);
    pid_t pid = p ? fork() : -1;
    if (pid == 0) {
        p[0] = 'c';
        _exit(0);
    }
    if (exited_ok(pid)) {
        ok = p[0] == 'c';
        p[1] = 'p';
    }
    if (fd >= 0) close(fd);
    row("memfd.fork-map", ok);
}

/* The child of exec-keeps: argv[3] names a file that holds 42 at its start, argv[4] one that was
 * made close-on-exec and is gone. */
int fdx_memfd_exec_child(char **argv) {
    int kept = atoi(argv[3]), gone = atoi(argv[4]);
    char *p = map(kept, PAGE, PROT_READ);
    if (!p || p[0] != 42) return 1;
    if (fcntl(gone, F_GETFD) != -1 || errno != EBADF) return 2;
    return 0;
}

static void exec_keeps(void) {
    int fd = memfd_create("keep", 0), cloexec = memfd_create("gone", MFD_CLOEXEC), ok = 0;
    if (fd >= 0 && cloexec >= 0 && ftruncate(fd, PAGE) == 0) {
        char *p = map(fd, PAGE, PROT_READ | PROT_WRITE);
        if (p) p[0] = 42;
        pid_t pid = p ? fork() : -1;
        if (pid == 0) {
            char kept[16], gone[16], *args[6], *env[] = {NULL};
            snprintf(kept, sizeof kept, "%d", fd);
            snprintf(gone, sizeof gone, "%d", cloexec);
            args[0] = (char *)"posix-fdx";
            args[1] = (char *)"exec-memfd";
            args[2] = (char *)"x";
            args[3] = kept;
            args[4] = gone;
            args[5] = NULL;
            execve(fdx_self, args, env);
            _exit(99);
        }
        ok = exited_ok(pid);
    }
    if (fd >= 0) close(fd);
    if (cloexec >= 0) close(cloexec);
    row("memfd.exec-keeps", ok);
}

/* The file is a regular one of mode 0777 (as Linux gives it), and the size is the grown one. */
static void fstat_row(void) {
    int fd = memfd_create("stat", 0), ok = 0;
    struct stat st;
    if (fd >= 0 && ftruncate(fd, 5000) == 0 && fstat(fd, &st) == 0)
        ok = S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0777 && st.st_size == 5000;
    if (fd >= 0) close(fd);
    row("memfd.fstat", ok);
}

/* The way weston shares a keymap: write it, seal the file, give it away; the receiver maps it for
 * reading, and a mapping that writes is refused. */
static void seals_keymap(void) {
    int fd = memfd_create("keymap", MFD_CLOEXEC | MFD_ALLOW_SEALING), ok = 0;
    const int all = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *w = map(fd, PAGE, PROT_READ | PROT_WRITE);
        if (w) {
            strcpy(w, "xkb_keymap");
            munmap(w, PAGE);
            ok = fcntl(fd, F_ADD_SEALS, all) == 0 && fcntl(fd, F_GET_SEALS) == all;
            /* No write mapping, any more seal, or change of the size. */
            ok = ok && map(fd, PAGE, PROT_READ | PROT_WRITE) == NULL && errno == EPERM;
            ok = ok && fcntl(fd, F_ADD_SEALS, F_SEAL_EXEC) == -1 && errno == EPERM;
            ok = ok && ftruncate(fd, PAGE / 2) == -1 && errno == EPERM;
            ok = ok && ftruncate(fd, 2 * PAGE) == -1 && errno == EPERM;
            /* A mapping that reads works, shared or private. */
            char *r = map(fd, PAGE, PROT_READ);
            void *q = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
            ok = ok && r && strcmp(r, "xkb_keymap") == 0 && q != MAP_FAILED &&
                 strcmp(q, "xkb_keymap") == 0;
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.seals-keymap", ok);
}

static void no_sealing_eperm(void) {
    int fd = memfd_create("plain", 0), ok = 0;
    if (fd >= 0) {
        ok = fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EPERM;
        ok = ok && (fcntl(fd, F_GET_SEALS) & F_SEAL_SEAL);
        close(fd);
    }
    row("memfd.no-sealing-eperm", ok);
}

/* The calls of seals on a descriptor that is no memfd are EINVAL. A pipe says so on every system.
 * A file says so too unless its file system keeps seals, as tmpfs does on Linux, so the file of
 * the probe itself is asked in the guest alone. */
static void seals_on_no_memfd(void) {
    int p[2], ok = 0;
    if (pipe(p) == 0) {
        ok = fcntl(p[0], F_GET_SEALS) == -1 && errno == EINVAL;
        ok = ok && fcntl(p[1], F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EINVAL;
        close(p[0]);
        close(p[1]);
    }
#ifdef FDX_GUEST
    int file = open(fdx_self, O_RDONLY);
    ok = ok && file >= 0;
    if (file >= 0) {
        ok = ok && fcntl(file, F_GET_SEALS) == -1 && errno == EINVAL;
        ok = ok && fcntl(file, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EINVAL;
        close(file);
    }
#endif
    row("memfd.seals-on-no-memfd-einval", ok);
}

/* A mapping longer than the file is made; the pages the file has work and a reference to the
 * pages past its end is SIGBUS. */
static void map_past_end(void) {
    int fd = memfd_create("past", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *p = map(fd, 2 * PAGE, PROT_READ | PROT_WRITE);
        if (p) {
            p[PAGE - 1] = 'e';
            pid_t pid = fork();
            if (pid == 0) {
                volatile char c = p[PAGE];
                (void)c;
                _exit(0);
            }
            ok = p[PAGE - 1] == 'e' && killed_by(pid, SIGBUS);
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.map-past-end", ok);
}

/* A private mapping that writes gets a copy: the file is as it was. */
static void private_copy(void) {
    int fd = memfd_create("private", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *s = map(fd, PAGE, PROT_READ | PROT_WRITE);
        char *c = s ? mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) : MAP_FAILED;
        if (s && c != MAP_FAILED) {
            s[0] = 'A';
            /* The copy of a page the file wrote after the mapping is not asked for: a new
             * private mapping shows the file as it is. */
            char *c2 = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
            ok = c2 != MAP_FAILED && c2[0] == 'A';
            if (ok) {
                c2[0] = 'B';
                c2[1] = 'C';
                ok = s[0] == 'A' && s[1] == 0 && c2[0] == 'B';
            }
            /* A new shared mapping sees the file as the shared mapping left it. */
            char *s2 = map(fd, PAGE, PROT_READ);
            ok = ok && s2 && s2[0] == 'A' && s2[1] == 0;
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.private-copy", ok);
}

/* Shortening the file under a mapping: Linux raises SIGBUS on the pages past the new end, the
 * guest keeps them (the row is yes when the reference works). */
static void shrink_no_sigbus(void) {
    int fd = memfd_create("shrink", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, 2 * PAGE) == 0) {
        char *p = map(fd, 2 * PAGE, PROT_READ | PROT_WRITE);
        if (p) {
            p[PAGE + 5] = 'X';
            ok = ftruncate(fd, PAGE) == 0;
            pid_t pid = ok ? fork() : -1;
            if (pid == 0) {
                volatile char c = p[PAGE + 5];
                (void)c;
                _exit(0);
            }
            ok = ok && exited_ok(pid);
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.shrink-no-sigbus", ok);
}

/* F_SEAL_WRITE with a writable mapping alive: Linux answers EBUSY, the guest seals. */
static void seal_write_busy(void) {
    int fd = memfd_create("busy", MFD_ALLOW_SEALING), ok = 0;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *p = map(fd, PAGE, PROT_READ | PROT_WRITE);
        if (p) ok = fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == -1 && errno == EBUSY;
    }
    if (fd >= 0) close(fd);
    row("memfd.seal-write-busy", ok);
}

/* A file grown a page at a time keeps one part for each growth up to the eighth (the guest's
 * parts are made by the growers): it is mapped whole, and its bytes hold where the parts meet. */
static void eight_parts(void) {
    int fd = memfd_create("eight", 0), ok = 0;
    if (fd >= 0) {
        ok = 1;
        for (int k = 1; k <= 8 && ok; k++) ok = ftruncate(fd, k * PAGE) == 0;
        char *p = ok ? map(fd, 8 * PAGE, PROT_READ | PROT_WRITE) : NULL;
        ok = p != NULL;
        for (int k = 0; k < 8 && ok; k++) p[k * PAGE] = (char)('a' + k), p[k * PAGE + PAGE - 1] = (char)('A' + k);
        char *q = ok ? map(fd, 8 * PAGE, PROT_READ) : NULL;
        for (int k = 0; k < 8 && ok && q; k++)
            ok = q[k * PAGE] == (char)('a' + k) && q[k * PAGE + PAGE - 1] == (char)('A' + k);
        ok = ok && q;
        /* A map from the middle of the file shows the same bytes. */
        char *m = ok ? mmap(NULL, 3 * PAGE, PROT_READ, MAP_SHARED, fd, 3 * PAGE) : MAP_FAILED;
        ok = ok && m != MAP_FAILED && m[0] == 'd' && m[2 * PAGE] == 'f';
        if (p) munmap(p, 8 * PAGE);
        if (q) munmap(q, 8 * PAGE);
        if (m != MAP_FAILED) munmap(m, 3 * PAGE);
        close(fd);
    }
    row("memfd.eight-parts", ok);
}

/* Grows the file to `size`, again for a while where the guest answers ENOSPC: the parts of the
 * files closed before are given back one file in a step of the service, a little later. */
static int grow_waiting(int fd, off_t size) {
    for (int tries = 0; tries < 2500; tries++) {
        if (ftruncate(fd, size) == 0) return 1;
        if (errno != ENOSPC) return 0;
        struct timespec t = {0, 2 * 1000000L};
        nanosleep(&t, NULL);
    }
    return 0;
}

/* Eight files of eight parts each: the 64 parts one root (the program and its children) may have
 * in the guest, made, written, mapped and closed again. */
static void many_parts(void) {
    int fds[8], made = 0, ok = 1;
    for (int i = 0; i < 8; i++) {
        fds[i] = memfd_create("many", 0);
        if (fds[i] < 0) {
            ok = 0;
            break;
        }
        made++;
        for (int k = 1; k <= 8 && ok; k++) ok = grow_waiting(fds[i], k * PAGE);
    }
    for (int i = 0; i < made && ok; i++) {
        char *p = map(fds[i], 8 * PAGE, PROT_READ | PROT_WRITE);
        if (!p) {
            ok = 0;
            break;
        }
        p[7 * PAGE + 1] = (char)i;
        ok = p[7 * PAGE + 1] == (char)i;
        munmap(p, 8 * PAGE);
    }
    row("memfd.many-parts", ok);
    /* The root has its 64 parts: one more is ENOSPC in the guest, where Linux has no such limit. */
    int more = memfd_create("more", 0), full = 0;
    if (more >= 0) {
        full = ftruncate(more, PAGE) == -1 && errno == ENOSPC;
        close(more);
    }
    row("memfd.root-part-limit", full);
    for (int i = 0; i < made; i++) close(fds[i]);
}

/* A mapping longer than the file keeps its pages past the end without access when the file grows
 * later (the guest), where Linux lets the program reach them. */
static void map_tail_grows(void) {
    int fd = memfd_create("tail", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, PAGE) == 0) {
        char *p = map(fd, 2 * PAGE, PROT_READ | PROT_WRITE);
        if (p && ftruncate(fd, 2 * PAGE) == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                p[PAGE] = 't';
                _exit(p[PAGE] == 't' ? 0 : 1);
            }
            ok = exited_ok(pid);
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.map-tail-grows", ok);
}

void fdx_memfd(void) {
    name_too_long();
    size_zero();
    grow_shared();
    scm_map();
    fork_map();
    exec_keeps();
    fstat_row();
    seals_keymap();
    no_sealing_eperm();
    seals_on_no_memfd();
    map_past_end();
    private_copy();
    shrink_no_sigbus();
    seal_write_busy();
    eight_parts();
    many_parts();
    map_tail_grows();
}
