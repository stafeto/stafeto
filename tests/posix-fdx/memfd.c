/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* memfd: an anonymous file in memory (memfd_create(2)), its growth, its mappings and its seals
 * (fcntl(2) F_ADD_SEALS), read, write and the offset, and mremap of its mappings. */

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

/* Linux's values, for a header that has none. */
#ifndef SEEK_DATA
#define SEEK_DATA 3
#define SEEK_HOLE 4
#endif

/* The mappings the rows leave: the guest's table of the mappings of memfds has 64 places, and a
 * mapping holds its file, so each row's are unmapped when it is over. */
static struct {
    void *p;
    size_t len;
} left[256];
static int lefts;

/* A shared mapping of `len` bytes of the file, or NULL with errno set. */
static char *map(int fd, size_t len, int prot) {
    void *p = mmap(NULL, len, prot, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED && lefts < 256) left[lefts].p = p, left[lefts++].len = len;
    return p == MAP_FAILED ? NULL : p;
}

static void unmap_all(void) {
    for (int k = 0; k < lefts; k++) munmap(left[k].p, left[k].len);
    lefts = 0;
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
            if (q != MAP_FAILED) munmap(q, PAGE);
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


/* A pattern byte of the file at `i`. */
static unsigned char pat(size_t i) { return (unsigned char)(i * 7 + (i >> 8)); }

static int fill_ok(const unsigned char *b, size_t from, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (b[i] != pat(from + i)) return 0;
    return 1;
}

static int fill_ok_odd(const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (b[i] != (unsigned char)(pat(i) | 1)) return 0;
    return 1;
}

/* write, then read from the start: a file of more than the window of the guest's copy (256 KiB). */
static void read_write(void) {
    int fd = memfd_create("rw", 0), ok = 0;
    static unsigned char big[270 * 1024 + 3];
    if (fd >= 0) {
        for (size_t i = 0; i < sizeof big; i++) big[i] = pat(i);
        ok = write(fd, "hello", 5) == 5 && lseek(fd, 0, SEEK_SET) == 0;
        char b[8] = {0};
        ok = ok && read(fd, b, 8) == 5 && memcmp(b, "hello", 5) == 0 && read(fd, b, 8) == 0;
        ok = ok && lseek(fd, 0, SEEK_SET) == 0 && write(fd, big, sizeof big) == (ssize_t)sizeof big;
        struct stat st;
        ok = ok && fstat(fd, &st) == 0 && st.st_size == (off_t)sizeof big;
        memset(big, 0, sizeof big);
        ok = ok && lseek(fd, 0, SEEK_SET) == 0 && read(fd, big, sizeof big) == (ssize_t)sizeof big &&
             fill_ok(big, 0, sizeof big);
        /* A read of nothing and a read at the end. */
        ok = ok && read(fd, big, 0) == 0 && read(fd, big, 10) == 0;
        close(fd);
    }
    row("memfd.read-write", ok);
}

/* The offset belongs to the open file description: the child's reads and the parent's go on one
 * after the other, and no byte is read twice. */
static void shared_offset(void) {
    int fd = memfd_create("offset", 0), ok = 0;
    unsigned char data[64], got[16];
    for (int i = 0; i < 64; i++) data[i] = (unsigned char)(i + 1);
    if (fd >= 0 && write(fd, data, 64) == 64 && lseek(fd, 0, SEEK_SET) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            if (read(fd, got, 16) != 16 || memcmp(got, data, 16) != 0) _exit(1);
            _exit(0);
        }
        ok = exited_ok(pid) && read(fd, got, 16) == 16 && memcmp(got, data + 16, 16) == 0;
        /* The parent moves the offset and the next child reads on from there. */
        pid = ok ? fork() : -1;
        if (pid == 0) {
            if (read(fd, got, 16) != 16 || memcmp(got, data + 32, 16) != 0) _exit(1);
            _exit(0);
        }
        ok = ok && exited_ok(pid) && lseek(fd, 0, SEEK_CUR) == 48;
        /* A child's seek moves the parent's offset. */
        pid = ok ? fork() : -1;
        if (pid == 0) _exit(lseek(fd, 8, SEEK_SET) == 8 ? 0 : 1);
        ok = ok && exited_ok(pid) && read(fd, got, 4) == 4 && memcmp(got, data + 8, 4) == 0;
    }
    if (fd >= 0) close(fd);
    row("memfd.shared-offset", ok);
}

/* pread and pwrite leave the offset alone; a pwrite past the end makes the file longer, with
 * zeros between. */
static void pread_pwrite(void) {
    int fd = memfd_create("pp", 0), ok = 0;
    if (fd >= 0) {
        char b[8] = {1, 1, 1, 1, 1, 1, 1, 1};
        struct stat st;
        ok = pwrite(fd, "abc", 3, 100) == 3 && lseek(fd, 0, SEEK_CUR) == 0 && fstat(fd, &st) == 0 &&
             st.st_size == 103;
        ok = ok && pread(fd, b, 3, 100) == 3 && memcmp(b, "abc", 3) == 0 &&
             lseek(fd, 0, SEEK_CUR) == 0;
        char z[100];
        memset(z, 1, sizeof z);
        ok = ok && pread(fd, z, 100, 0) == 100;
        for (int i = 0; i < 100 && ok; i++) ok = z[i] == 0;
        /* At and past the end: nothing; a short read at the end of the file. */
        ok = ok && pread(fd, b, 8, 103) == 0 && pread(fd, b, 8, 1000) == 0 &&
             pread(fd, b, 8, 100) == 3;
        errno = 0;
        ok = ok && pwrite(fd, "x", 1, -1) == -1 && errno == EINVAL;
        errno = 0;
        ok = ok && pread(fd, b, 1, -1) == -1 && errno == EINVAL;
        close(fd);
    }
    row("memfd.pread-pwrite", ok);
}

/* lseek from the end and from the offset, and what a seek that ends below 0 is. */
static void lseek_end(void) {
    int fd = memfd_create("seek", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, 2 * PAGE) == 0) {
        static char full[2 * PAGE];
        memset(full, 'd', sizeof full);
        ok = pwrite(fd, full, sizeof full, 0) == (ssize_t)sizeof full;
        ok = ok && lseek(fd, 0, SEEK_END) == 2 * PAGE && lseek(fd, -3, SEEK_END) == 2 * PAGE - 3 &&
             lseek(fd, 2, SEEK_CUR) == 2 * PAGE - 1 && lseek(fd, 5, SEEK_SET) == 5;
        errno = 0;
        ok = ok && lseek(fd, -6, SEEK_CUR) == -1 && errno == EINVAL && lseek(fd, 0, SEEK_CUR) == 5;
        errno = 0;
        ok = ok && lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL;
        errno = 0;
        ok = ok && lseek(fd, 0, 77) == -1 && errno == EINVAL;
        /* A seek past the end is allowed and reads nothing. */
        char b[4];
        ok = ok && lseek(fd, 3 * PAGE, SEEK_SET) == 3 * PAGE && read(fd, b, 4) == 0;
        /* A file written to the end is data to the end, and its hole is the end. */
        ok = ok && lseek(fd, 100, SEEK_DATA) == 100 && lseek(fd, 100, SEEK_HOLE) == 2 * PAGE;
        errno = 0;
        ok = ok && lseek(fd, 2 * PAGE, SEEK_DATA) == -1 && errno == ENXIO;
        close(fd);
    }
    row("memfd.lseek-end", ok);
}

/* A write past the end makes the file longer (and a map sees what the write put there, as the
 * write sees what the map put). */
static void write_grows(void) {
    int fd = memfd_create("wg", 0), ok = 0;
    static char data[5000];
    memset(data, 'w', sizeof data);
    if (fd >= 0) {
        struct stat st;
        ok = write(fd, data, 3000) == 3000 && fstat(fd, &st) == 0 && st.st_size == 3000;
        ok = ok && write(fd, data, sizeof data) == (ssize_t)sizeof data && fstat(fd, &st) == 0 &&
             st.st_size == 8000;
        char *p = ok ? map(fd, 8000, PROT_READ | PROT_WRITE) : NULL;
        ok = ok && p && p[0] == 'w' && p[7999] == 'w' && p[8000 - 1] == 'w';
        if (p) {
            p[10] = 'M';
            char b[1] = {0};
            ok = ok && pread(fd, b, 1, 10) == 1 && b[0] == 'M';
            ok = ok && pwrite(fd, "N", 1, 11) == 1 && p[11] == 'N';
            /* The size set by ftruncate and then written: the parts hold what was written. */
            munmap(p, 8000);
        }
        close(fd);
    }
    row("memfd.write-grows", ok);
}

/* F_SEAL_WRITE and F_SEAL_FUTURE_WRITE refuse write and pwrite with EPERM, reads go on, and
 * F_SEAL_GROW refuses a write that makes the file longer. */
static void write_sealed_eperm(void) {
    int fd = memfd_create("ws", MFD_ALLOW_SEALING), ok = 0;
    if (fd >= 0 && write(fd, "0123456789", 10) == 10 && fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0) {
        errno = 0;
        ok = pwrite(fd, "z", 1, 10) == -1 && errno == EPERM && pwrite(fd, "z", 1, 9) == 1;
        ok = ok && lseek(fd, 0, SEEK_END) == 10;
        errno = 0;
        ok = ok && write(fd, "z", 1) == -1 && errno == EPERM;
        ok = ok && fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0;
        errno = 0;
        ok = ok && write(fd, "y", 1) == -1 && errno == EPERM;
        errno = 0;
        ok = ok && pwrite(fd, "y", 1, 0) == -1 && errno == EPERM;
        char b[4] = {0};
        ok = ok && pread(fd, b, 4, 0) == 4 && memcmp(b, "0123", 4) == 0;
        ok = ok && lseek(fd, 0, SEEK_SET) == 0 && read(fd, b, 4) == 4;
    }
    if (fd >= 0) close(fd);
    row("memfd.write-sealed-eperm", ok);
}

/* A file shortened and made longer again, and one written past the old end, shows zeros where the
 * bytes left the file, through read, pread and a mapping alike. */
static void shrink_grow_zero(void) {
    int fd = memfd_create("zero", 0), ok = 0;
    if (fd >= 0 && ftruncate(fd, 3 * PAGE) == 0) {
        char *p = map(fd, 3 * PAGE, PROT_READ | PROT_WRITE);
        ok = p != NULL;
        if (p) {
            memset(p, 'S', 3 * PAGE);
            ok = ftruncate(fd, 100) == 0 && ftruncate(fd, 3 * PAGE) == 0;
            for (int i = 0; i < 3 * PAGE && ok; i++) ok = p[i] == (i < 100 ? 'S' : 0);
            static char b[3 * PAGE];
            ok = ok && pread(fd, b, sizeof b, 0) == (ssize_t)sizeof b;
            for (int i = 0; i < 3 * PAGE && ok; i++) ok = b[i] == (i < 100 ? 'S' : 0);
            /* A write past the end reaches over the old bytes too. */
            ok = ok && ftruncate(fd, 10) == 0 && pwrite(fd, "E", 1, 2 * PAGE) == 1 &&
                 p[2 * PAGE] == 'E' && p[10] == 0 && p[PAGE] == 0 && p[2 * PAGE - 1] == 0;
            munmap(p, 3 * PAGE);
        }
        close(fd);
    }
    row("memfd.shrink-grow-zero", ok);
}

/* A write seal does not stop a shortening (only F_SEAL_SHRINK does), and what left the file reads
 * as zeros when it grows again. */
static void shrink_under_write_seal(void) {
    int fd = memfd_create("sws", MFD_ALLOW_SEALING), ok = 0;
    static char b[2 * PAGE];
    if (fd >= 0 && ftruncate(fd, 2 * PAGE) == 0) {
        memset(b, 'W', sizeof b);
        ok = pwrite(fd, b, sizeof b, 0) == (ssize_t)sizeof b &&
             fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) == 0;
        struct stat st;
        ok = ok && ftruncate(fd, 100) == 0 && fstat(fd, &st) == 0 && st.st_size == 100;
        ok = ok && ftruncate(fd, 2 * PAGE) == 0 && pread(fd, b, sizeof b, 0) == (ssize_t)sizeof b;
        for (int i = 0; i < 2 * PAGE && ok; i++) ok = b[i] == (i < 100 ? 'W' : 0);
        /* F_SEAL_SHRINK is the seal that forbids it. */
        ok = ok && fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK) == 0;
        errno = 0;
        ok = ok && ftruncate(fd, 10) == -1 && errno == EPERM;
    }
    if (fd >= 0) close(fd);
    row("memfd.shrink-under-write-seal", ok);
}

/* A mapping of one page of a file with a mapping of its own right after it. */
static char *blocked(int fd, int other, char **second) {
    char *region = mmap(NULL, 8 * PAGE, PROT_READ, MAP_SHARED, other, 0);
    if (region == MAP_FAILED) return NULL;
    munmap(region, 8 * PAGE);
    char *a = mmap(region, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0);
    if (a == MAP_FAILED) return NULL;
    *second = mmap(a + PAGE, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, other, 0);
    return *second == MAP_FAILED || *second != a + PAGE ? NULL : a;
}

/* mremap with MREMAP_MAYMOVE: the pages of the file that follow, at a new place when something
 * is mapped right after the range; the bytes kept, the new range zero and shared with the file. */
static void mremap_maymove(void) {
    int fd = memfd_create("mv", 0), other = memfd_create("other", 0), ok = 0;
    if (fd >= 0 && other >= 0 && ftruncate(fd, PAGE) == 0 && ftruncate(other, 8 * PAGE) == 0) {
        char *second = NULL;
        char *a = blocked(fd, other, &second);
        ok = a != NULL;
        if (ok) {
            a[0] = 'a';
            a[PAGE - 1] = 'z';
            ok = ftruncate(fd, 3 * PAGE) == 0;
            char *q = ok ? mremap(a, PAGE, 3 * PAGE, MREMAP_MAYMOVE) : MAP_FAILED;
            ok = ok && q != MAP_FAILED && q != a && q[0] == 'a' && q[PAGE - 1] == 'z';
            for (int i = PAGE; i < 3 * PAGE && ok; i++) ok = q[i] == 0;
            if (ok) {
                q[3 * PAGE - 1] = 'e';
                char b[1] = {0};
                ok = pread(fd, b, 1, 3 * PAGE - 1) == 1 && b[0] == 'e';
                /* A shorter mapping keeps the first pages. */
                char *r = mremap(q, 3 * PAGE, 2 * PAGE, MREMAP_MAYMOVE);
                ok = ok && r == q && r[0] == 'a';
                munmap(r, 2 * PAGE);
            }
            munmap(second, PAGE);
        }
    }
    if (fd >= 0) close(fd);
    if (other >= 0) close(other);
    row("memfd.mremap-maymove", ok);
}

/* mremap without MREMAP_MAYMOVE grows in place when the pages after the range are free, and is
 * ENOMEM when they are not. */
static void mremap_in_place(void) {
    int fd = memfd_create("ip", 0), other = memfd_create("other2", 0), ok = 0;
    if (fd >= 0 && other >= 0 && ftruncate(fd, 4 * PAGE) == 0 && ftruncate(other, 8 * PAGE) == 0) {
        char *second = NULL;
        char *a = blocked(fd, other, &second);
        ok = a != NULL;
        if (ok) {
            a[1] = 'i';
            errno = 0;
            ok = mremap(a, PAGE, 2 * PAGE, 0) == MAP_FAILED && errno == ENOMEM && a[1] == 'i';
            munmap(second, PAGE);
            /* The pages after are free again. */
            char *q = mremap(a, PAGE, 4 * PAGE, 0);
            ok = ok && q == a && a[1] == 'i' && a[4 * PAGE - 1] == 0;
            if (ok) {
                a[3 * PAGE] = 'k';
                char b[1] = {0};
                ok = pread(fd, b, 1, 3 * PAGE) == 1 && b[0] == 'k';
            }
            munmap(a, 4 * PAGE);
        }
    }
    if (fd >= 0) close(fd);
    if (other >= 0) close(other);
    row("memfd.mremap-in-place", ok);
}

/* mremap of a mapping that is no memfd's: ENOSYS in the guest; Linux resizes it. */
static void mremap_other_enosys(void) {
    char *p = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int ok = 0;
    if (p != MAP_FAILED) {
        errno = 0;
        void *q = mremap(p, 2 * PAGE, 4 * PAGE, MREMAP_MAYMOVE);
        ok = q == MAP_FAILED && errno == ENOSYS;
        munmap(q == MAP_FAILED ? p : q, q == MAP_FAILED ? 2 * PAGE : 4 * PAGE);
    }
    row("memfd.mremap-other-enosys", ok);
}

/* The mapping holds the file: after the last descriptor went, the file grown by another process
 * is followed by mremap (libwayland's server closes the descriptor of a pool right after mmap). */
static void mremap_after_close(void) {
    int fd = memfd_create("held", 0), ok = 0, gate[2], back[2];
    if (fd >= 0 && ftruncate(fd, PAGE) == 0 && pipe(gate) == 0 && pipe(back) == 0) {
        char *a = map(fd, PAGE, PROT_READ | PROT_WRITE);
        pid_t pid = a ? fork() : -1;
        if (pid == 0) {
            char c;
            if (read(gate[0], &c, 1) != 1) _exit(1);
            if (ftruncate(fd, 3 * PAGE) != 0 || pwrite(fd, "n", 1, 2 * PAGE + 5) != 1) _exit(2);
            if (write(back[1], "x", 1) != 1) _exit(3);
            _exit(0);
        }
        if (a) a[7] = 'o';
        close(fd);
        /* The child grows the file; the parent has no descriptor of it. */
        char c = 0;
        ok = pid > 0 && write(gate[1], "g", 1) == 1 && read(back[0], &c, 1) == 1 && exited_ok(pid);
        char *q = ok ? mremap(a, PAGE, 3 * PAGE, MREMAP_MAYMOVE) : MAP_FAILED;
        ok = ok && q != MAP_FAILED && q[7] == 'o' && q[2 * PAGE + 5] == 'n' && q[PAGE] == 0;
        if (q != MAP_FAILED) munmap(q, 3 * PAGE);
        close(gate[0]), close(gate[1]), close(back[0]), close(back[1]);
        row("memfd.mremap-after-close", ok);
        return;
    }
    if (fd >= 0) close(fd);
    row("memfd.mremap-after-close", ok);
}

/* In the guest a memfd closed while a mapping shows it stays until the mapping goes (24 of them
 * fill the room of a root); Linux counts no such room, and the row is yes there. */
static void hold_released(void) {
#ifdef FDX_GUEST
    char *maps[40];
    int made = 0, ok = 0;
    for (; made < 40; made++) {
        int fd = memfd_create("hold", 0);
        if (fd < 0) break;
        maps[made] = ftruncate(fd, PAGE) == 0 ? map(fd, PAGE, PROT_READ) : NULL;
        close(fd);
        if (!maps[made]) break;
    }
    /* The room of the root is full though no descriptor is open. */
    int more = memfd_create("more", 0);
    ok = made > 0 && made < 40 && more == -1 && errno == ENFILE;
    if (more >= 0) close(more);
    for (int k = 0; k < made; k++) munmap(maps[k], PAGE);
    /* The descriptions go with the last mapping: the room is free again (the closes go one
     * turn of the service after the unmaps). */
    int again = -1;
    for (int tries = 0; tries < 2500 && again < 0 && ok; tries++) {
        again = memfd_create("again", 0);
        if (again < 0) {
            struct timespec t = {0, 2 * 1000000L};
            nanosleep(&t, NULL);
        }
    }
    ok = ok && again >= 0;
    if (again >= 0) close(again);
    row("memfd.hold-released", ok);
#else
    row("memfd.hold-released", 1);
#endif
}

/* A child of fork shows the mappings of its parent, and holds the files that only they hold. */
static void fork_hold(void) {
    int fd = memfd_create("fh", 0), ok = 0, gate[2], back[2];
    if (fd >= 0 && ftruncate(fd, PAGE) == 0 && pipe(gate) == 0 && pipe(back) == 0) {
        char *a = map(fd, PAGE, PROT_READ | PROT_WRITE);
        pid_t keeper = a ? fork() : -1;
        if (keeper == 0) {
            /* The keeper holds a descriptor, grows the file and waits. */
            char c;
            if (ftruncate(fd, 2 * PAGE) != 0 || pwrite(fd, "k", 1, PAGE + 3) != 1) _exit(1);
            if (write(back[1], "x", 1) != 1 || read(gate[0], &c, 1) != 1) _exit(2);
            _exit(0);
        }
        char c = 0;
        ok = keeper > 0 && read(back[0], &c, 1) == 1;
        if (a) a[1] = 'f';
        close(fd);
        pid_t pid = ok ? fork() : -1;
        if (pid == 0) {
            char *q = mremap(a, PAGE, 2 * PAGE, MREMAP_MAYMOVE);
            _exit(q != MAP_FAILED && q[1] == 'f' && q[PAGE + 3] == 'k' ? 0 : 1);
        }
        ok = ok && exited_ok(pid);
        if (keeper > 0) {
            if (write(gate[1], "g", 1) != 1) {
                ok = 0;
                kill(keeper, SIGKILL);
            }
            ok = exited_ok(keeper) && ok;
        }
        close(gate[0]), close(gate[1]), close(back[0]), close(back[1]);
        row("memfd.fork-hold", ok);
        return;
    }
    if (fd >= 0) close(fd);
    row("memfd.fork-hold", ok);
}

/* The table of the guest has 64 places for the mappings of memfds of a process, and the 65th mmap
 * is ENOMEM; Linux has no such table. */
static void map_table_full(void) {
    int fd = memfd_create("table", 0), ok = 0, made = 0;
    char *maps[70];
    if (fd >= 0 && ftruncate(fd, 70 * PAGE) == 0) {
        for (; made < 70; made++) {
            void *p = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, (off_t)made * PAGE);
            if (p == MAP_FAILED) break;
            maps[made] = p;
        }
        ok = made == 64 && errno == ENOMEM;
        for (int k = 0; k < made; k++) munmap(maps[k], PAGE);
    }
    if (fd >= 0) close(fd);
    row("memfd.map-table-full", ok);
}

/* A write seal keeps the bytes of a shortened file: those before the new end stay as they were
 * (the tail of the page of the end is no byte of the file, and reads as zero when the file grows
 * again). */
static void shrink_under_write_seal_keeps(void) {
    int fd = memfd_create("keeps", MFD_ALLOW_SEALING), ok = 0;
    static unsigned char b[2 * PAGE];
    if (fd >= 0 && ftruncate(fd, 2 * PAGE) == 0) {
        for (size_t i = 0; i < sizeof b; i++) b[i] = (unsigned char)(pat(i) | 1);
        ok = pwrite(fd, b, sizeof b, 0) == (ssize_t)sizeof b && fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0;
        ok = ok && ftruncate(fd, 100) == 0;
        unsigned char c[2 * PAGE];
        memset(c, 0xee, sizeof c);
        ok = ok && pread(fd, c, 100, 0) == 100 && fill_ok_odd(c, 100);
        ok = ok && ftruncate(fd, 2 * PAGE) == 0 && pread(fd, c, sizeof c, 0) == (ssize_t)sizeof c &&
             fill_ok_odd(c, 100);
        for (int i = 100; i < 2 * PAGE && ok; i++) ok = c[i] == 0;
        /* The same through a read-only mapping. */
        unsigned char *p = ok ? (unsigned char *)map(fd, 2 * PAGE, PROT_READ) : NULL;
        ok = ok && p != NULL && fill_ok_odd(p, 100) && p[100] == 0 && p[PAGE + 5] == 0;
    }
    if (fd >= 0) close(fd);
    row("memfd.shrink-under-write-seal-keeps", ok);
}

/* The service refuses a write grant for a page that holds a byte of a shortened sealed file
 * (the grant a hostile holder would ask for); it grants the pages past it. Guest only. */
#ifdef FDX_GUEST
extern int stafeto_memfd_zero_probe(int fd, long offset);
#endif
static void zero_grant_refused(void) {
#ifdef FDX_GUEST
    int fd = memfd_create("grant", MFD_ALLOW_SEALING), ok = 0;
    if (fd >= 0 && ftruncate(fd, 3 * PAGE) == 0 && fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0 &&
        ftruncate(fd, PAGE + 100) == 0) {
        ok = stafeto_memfd_zero_probe(fd, 0) == 0 && stafeto_memfd_zero_probe(fd, PAGE) == 0 &&
             stafeto_memfd_zero_probe(fd, 2 * PAGE) == 1;
    }
    if (fd >= 0) close(fd);
    row("memfd.zero-grant-refused", ok);
#else
    row("memfd.zero-grant-refused", 1);
#endif
}

/* The hold belongs to the mapping: a child of fork shows the mapping of its parent and keeps the
 * file though its descriptor has FD_CLOFORK (the guest's flag; Linux has none). */
static void clofork_hold(void) {
    int fd = memfd_create("cf", 0), ok = 0, gate[2], back[2];
    if (fd >= 0 && ftruncate(fd, PAGE) == 0 && pipe(gate) == 0 && pipe(back) == 0) {
        char *a = map(fd, PAGE, PROT_READ | PROT_WRITE);
        pid_t keeper = a ? fork() : -1;
        if (keeper == 0) {
            char c;
            if (ftruncate(fd, 2 * PAGE) != 0 || pwrite(fd, "c", 1, PAGE + 9) != 1) _exit(1);
            if (write(back[1], "x", 1) != 1 || read(gate[0], &c, 1) != 1) _exit(2);
            _exit(0);
        }
        char c = 0;
        ok = keeper > 0 && read(back[0], &c, 1) == 1;
        if (a) a[2] = 'z';
#ifdef FD_CLOFORK
        ok = ok && fcntl(fd, F_SETFD, FD_CLOFORK) == 0;
#endif
        pid_t pid = ok ? fork() : -1;
        if (pid == 0) {
            char *q = mremap(a, PAGE, 2 * PAGE, MREMAP_MAYMOVE);
            _exit(q != MAP_FAILED && q[2] == 'z' && q[PAGE + 9] == 'c' ? 0 : 1);
        }
        ok = ok && exited_ok(pid);
        if (keeper > 0) {
            if (write(gate[1], "g", 1) != 1) {
                ok = 0;
                kill(keeper, SIGKILL);
            }
            ok = exited_ok(keeper) && ok;
        }
        close(gate[0]), close(gate[1]), close(back[0]), close(back[1]);
    }
    if (fd >= 0) close(fd);
    row("memfd.clofork-hold", ok);
}

/* Unmapping the middle of a mapping needs a place in the guest's table of 64 for the second half;
 * with none the call is ENOMEM before it changes anything, and the mapping stays whole and known.
 * Linux splits it (it has no such table). */
static void munmap_split_enomem(void) {
    int fd = memfd_create("split", 0), ok = 0;
    char *maps[64];
    int made = 0;
    if (fd >= 0 && ftruncate(fd, 80 * PAGE) == 0) {
        char *big = mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (big != MAP_FAILED) {
            big[PAGE] = 'm';
            for (; made < 64; made++) {
                void *p = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, (off_t)(4 + made) * PAGE);
                if (p == MAP_FAILED) break;
                maps[made] = p;
            }
            /* The table is full, or Linux has no table and the loop ran to its end. */
            errno = 0;
            int cut = munmap(big + PAGE, PAGE);
            int refused = cut == -1 && errno == ENOMEM;
            /* Nothing changed: the page is still there and the mapping is still known (mremap
             * finds it in the table; it is ENOSYS for a mapping the table lost). */
            ok = refused && big[PAGE] == 'm' && mremap(big, 3 * PAGE, 3 * PAGE, 0) == big;
            for (int k = 0; k < made; k++) munmap(maps[k], PAGE);
            munmap(big, 3 * PAGE);
        }
    }
    if (fd >= 0) close(fd);
    row("memfd.munmap-split-enomem", ok);
}

void fdx_memfd(void) {
    name_too_long();
    unmap_all();
    size_zero();
    unmap_all();
    grow_shared();
    unmap_all();
    scm_map();
    unmap_all();
    fork_map();
    unmap_all();
    exec_keeps();
    unmap_all();
    fstat_row();
    unmap_all();
    seals_keymap();
    unmap_all();
    no_sealing_eperm();
    unmap_all();
    seals_on_no_memfd();
    unmap_all();
    map_past_end();
    unmap_all();
    private_copy();
    unmap_all();
    shrink_no_sigbus();
    unmap_all();
    seal_write_busy();
    unmap_all();
    eight_parts();
    unmap_all();
    many_parts();
    unmap_all();
    map_tail_grows();
    unmap_all();
    read_write();
    unmap_all();
    shared_offset();
    unmap_all();
    pread_pwrite();
    unmap_all();
    lseek_end();
    unmap_all();
    write_grows();
    unmap_all();
    write_sealed_eperm();
    unmap_all();
    shrink_grow_zero();
    unmap_all();
    shrink_under_write_seal();
    unmap_all();
    mremap_maymove();
    unmap_all();
    mremap_in_place();
    unmap_all();
    mremap_other_enosys();
    unmap_all();
    mremap_after_close();
    unmap_all();
    hold_released();
    unmap_all();
    fork_hold();
    unmap_all();
    map_table_full();
    unmap_all();
    shrink_under_write_seal_keeps();
    unmap_all();
    zero_grant_refused();
    unmap_all();
    clofork_hold();
    unmap_all();
    munmap_split_enomem();
    unmap_all();
}
