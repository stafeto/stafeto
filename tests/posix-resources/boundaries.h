/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>

/* Each row runs in a child. A setup or readback failure must never count
 * as the expected refusal, even when the errno happens to match. */
#define REQUIRE(c) do { if (!(c)) { \
    printf("boundary line %d: %s (errno %d)\n", __LINE__, #c, errno); \
    fflush(stdout); return -1; } } while (0)

/* Run first, before any other role charges names to this expenditure root.
 * Hard links use a single inode so that the inode share cannot bind first. */
static int directory_entries(int n) {
    const char *source = "/tmp/limit-source";
    char name[64];
    struct stat st;
    if (n < LIMIT_ENTRIES) {
        int fd = open(source, O_CREAT | O_EXCL | O_RDWR, 0600);
        REQUIRE(fd >= 0 && close(fd) == 0);
        for (int i = 2; i < n; i++) {
            snprintf(name, sizeof name, "/tmp/limit-entry-%d", i);
            REQUIRE(link(source, name) == 0);
        }
    }
    snprintf(name, sizeof name, "/tmp/limit-entry-%d", n);
    int error = link(source, name) ? errno : 0;
    REQUIRE(stat(source, &st) == 0 && st.st_nlink == (nlink_t)(n - !!error));
    if (error) REQUIRE(access(name, F_OK) == -1 && errno == ENOENT);
    if (n > LIMIT_ENTRIES) {
        for (int i = 2; i <= n - !!error; i++) {
            snprintf(name, sizeof name, "/tmp/limit-entry-%d", i);
            REQUIRE(unlink(name) == 0);
        }
        REQUIRE(unlink(source) == 0);
    }
    return error;
}

static int pending_connections(int n) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "/tmp/limit.sock"};
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    REQUIRE(listener >= 0 && bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
    REQUIRE(listen(listener, LIMIT_BACKLOG) == 0);
    int clients[LIMIT_BACKLOG + 1], error = 0;
    for (int i = 0; i < n; i++) {
        int c = clients[i] = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
        REQUIRE(c >= 0);
        if (connect(c, (struct sockaddr *)&addr, sizeof addr)) {
            error = errno;
            REQUIRE(i == n - 1);
            break;
        }
        REQUIRE(write(c, &i, sizeof i) == sizeof i);
    }
    for (int i = 0; i < n - !!error; i++) {
        int peer = accept(listener, NULL, NULL), id = -1;
        REQUIRE(peer >= 0 && read(peer, &id, sizeof id) == sizeof id && id == i);
        REQUIRE(close(peer) == 0);
    }
    REQUIRE(accept(listener, NULL, NULL) == -1 && errno == EAGAIN);
    for (int i = 0; i < n; i++) REQUIRE(close(clients[i]) == 0);
    REQUIRE(close(listener) == 0 && unlink(addr.sun_path) == 0);
    return error;
}

static int datagram_bytes(int n) {
    int pair[2];
    char data[LIMIT_DGRAM + 1], got[sizeof data];
    memset(data, 'd', sizeof data);
    REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) == 0);
    ssize_t sent = send(pair[0], data, n, 0);
    int error = sent < 0 ? errno : 0;
    if (!error) REQUIRE(sent == n && recv(pair[1], got, sizeof got, 0) == n && !memcmp(got, data, n));
    REQUIRE(recv(pair[1], got, sizeof got, 0) == -1 && errno == EAGAIN);
    REQUIRE(close(pair[0]) == 0 && close(pair[1]) == 0);
    return error;
}

static int passed_handles(int n) {
    int pair[2], p[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) == 0 && pipe(p) == 0);
    union { struct cmsghdr align; char bytes[CMSG_SPACE((LIMIT_RIGHTS + 1) * sizeof(int))]; } buf = {0};
    char ch = 'x';
    struct iovec iov = {&ch, 1};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf.bytes,
                         .msg_controllen = CMSG_SPACE(n * sizeof(int))};
    struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
    REQUIRE(h);
    h->cmsg_len = CMSG_LEN(n * sizeof(int));
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    for (int i = 0; i < n; i++) ((int *)CMSG_DATA(h))[i] = p[1];
    ssize_t sent = sendmsg(pair[0], &msg, 0);
    int error = sent < 0 ? errno : 0;
    if (!error) {
        memset(buf.bytes, 0, sizeof buf);
        REQUIRE(sent == 1 && recvmsg(pair[1], &msg, 0) == 1);
        h = CMSG_FIRSTHDR(&msg);
        REQUIRE(h && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(n * sizeof(int)));
        for (int i = 0; i < n; i++) {
            int fd = ((int *)CMSG_DATA(h))[i];
            REQUIRE(write(fd, "a", 1) == 1 && read(p[0], &ch, 1) == 1 && ch == 'a' && close(fd) == 0);
        }
    }
    REQUIRE(recv(pair[1], &ch, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    REQUIRE(write(p[1], "b", 1) == 1 && read(p[0], &ch, 1) == 1 && ch == 'b');
    REQUIRE(!close(pair[0]) && !close(pair[1]) && !close(p[0]) && !close(p[1]));
    return error;
}

static int message_bytes(int n) {
    struct { long type; char text[LIMIT_TEXT + 1]; } msg = {.type = 1}, got;
    memset(msg.text, 'm', sizeof msg.text);
    int id = msgget(IPC_PRIVATE, 0600);
    REQUIRE(id >= 0);
    int error = msgsnd(id, &msg, n, IPC_NOWAIT) ? errno : 0;
    if (!error) REQUIRE(msgrcv(id, &got, sizeof got.text, 0, IPC_NOWAIT) == n &&
                        got.type == 1 && !memcmp(msg.text, got.text, n));
    int empty = msgrcv(id, &got, sizeof got.text, 0, IPC_NOWAIT) == -1 && errno == ENOMSG;
    REQUIRE(msgctl(id, IPC_RMID, NULL) == 0 && empty);
    return error;
}

static int sem_value(int n) {
    int id = semget(IPC_PRIVATE, 1, 0600);
    REQUIRE(id >= 0);
    union { int val; unsigned short *array; } value = {.val = n};
    int error = semctl(id, 0, SETVAL, value) < 0 ? errno : 0;
    int got = semctl(id, 0, GETVAL);
    REQUIRE(semctl(id, 0, IPC_RMID) == 0 && got == (error ? 0 : n));
    return error;
}

static int sem_operations(int n) {
    int id = semget(IPC_PRIVATE, 1, 0600);
    REQUIRE(id >= 0);
    struct sembuf ops[LIMIT_OPS + 1];
    for (int i = 0; i < n; i++) ops[i] = (struct sembuf){0, 1, IPC_NOWAIT};
    int error = semop(id, ops, n) ? errno : 0;
    int got = semctl(id, 0, GETVAL);
    REQUIRE(semctl(id, 0, IPC_RMID) == 0 && got == (error ? 0 : n));
    return error;
}

static int group_count(int n) {
    gid_t set[LIMIT_GROUPS + 1], got[LIMIT_GROUPS + 1];
    for (int i = 0; i < n; i++) set[i] = G32_BASE + i;
    int error = setgroups(n, set) ? errno : 0;
    int count = error ? n - 1 : n;
    REQUIRE(getgroups(n, got) == count && !memcmp(set, got, count * sizeof *got));
    return error;
}

static int descriptor(int n) {
    int src = open("/dev/null", O_RDONLY);
    REQUIRE(src >= 0);
    int fd = dup2(src, n - 1);
    int error = fd < 0 ? errno : 0;
    REQUIRE(fcntl(src, F_GETFD) >= 0);
    if (error) REQUIRE(fcntl(n - 1, F_GETFD) == -1 && errno == EBADF);
    else REQUIRE(fd == n - 1 && close(fd) == 0);
    REQUIRE(close(src) == 0);
    return error;
}

static int create_name(char *path) {
    REQUIRE(path);
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    int error = fd < 0 ? errno : 0;
    if (!error) REQUIRE(write(fd, "x", 1) == 1 && close(fd) == 0 && unlink(path) == 0);
    free(path);
    return error;
}

static int pathname(int n) {
    int error = create_name(long_name("/tmp", "limit-path", n));
    REQUIRE(access("/tmp/limit-path", F_OK) == -1 && errno == ENOENT);
    return error;
}

static int component(int n) {
    const char dir[] = "/tmp/limit-dir";
    REQUIRE(mkdir(dir, 0700) == 0);
    char *path = malloc(sizeof dir + n + 1);
    REQUIRE(path);
    memcpy(path, dir, sizeof dir - 1);
    path[sizeof dir - 1] = '/';
    memset(path + sizeof dir, 'n', n);
    path[sizeof dir + n] = 0;
    int error = create_name(path);
    REQUIRE(rmdir(dir) == 0);
    return error;
}

static int link_count(int n) {
    char path[64], target[64] = "/bin/procs-child";
    struct stat expected, got;
    REQUIRE(stat(target, &expected) == 0);
    for (int i = 0; i < n; i++) {
        snprintf(path, sizeof path, "/tmp/limit-link-%d", i);
        REQUIRE(symlink(target, path) == 0);
        strcpy(target, path);
    }
    int error = stat(path, &got) ? errno : 0;
    if (!error) REQUIRE(got.st_ino == expected.st_ino && got.st_dev == expected.st_dev);
    for (int i = n - 1; i >= 0; i--) {
        snprintf(path, sizeof path, "/tmp/limit-link-%d", i);
        REQUIRE(unlink(path) == 0);
    }
    return error;
}

static int arguments(int n) {
    int error = argmax_run(argmax_len() + n - ARG_MAX, 0);
    int status;
    REQUIRE(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD);
    return error;
}

/* Use the same mapping entry as pthread_create. Hold one other stack
 * across the request and check that both ends retain their contents. */
extern intptr_t stafeto_stack_map(size_t, size_t);
extern void stafeto_probe_heap(uint64_t *);
static int lazy_room(int n) {
    size_t page = sysconf(_SC_PAGESIZE), size = LIMIT_GUARD / 16 * page;
    intptr_t live = stafeto_stack_map(size, page);
    REQUIRE(live > 0);
    volatile unsigned char *p = (volatile unsigned char *)live;
    p[0] = 1;
    p[size - 1] = 2;
    /* This image has the small room. Count the heap and the live stack
     * towards n, then request the remaining pages as stack and guard. */
    uint64_t before[11], after[11];
    stafeto_probe_heap(before);
    REQUIRE(before[0] == LIMIT_GUARD && before[1] > size / page + 1);
    size_t guard = (n - (before[0] - before[1])) * page - size;
    intptr_t at = stafeto_stack_map(size, guard);
    if (at > 0) {
        volatile unsigned char *q = (volatile unsigned char *)at;
        q[0] = 3;
        q[size - 1] = 4;
        REQUIRE(q[0] == 3 && q[size - 1] == 4);
        REQUIRE(munmap((void *)(at - guard), size + guard) == 0);
    }
    REQUIRE(p[0] == 1 && p[size - 1] == 2);
    stafeto_probe_heap(after);
    REQUIRE(!memcmp(before, after, 7 * sizeof *before));
    REQUIRE(munmap((void *)(live - page), size + page) == 0);
    return at > 0 ? 0 : (int)-at;
}

static void boundaries(void) {
    static const struct { const char *name; int limit; int (*call)(int); int error; } rows[] = {
        {"link directory entries", LIMIT_ENTRIES, directory_entries, ENOSPC},
        {"connect backlog", LIMIT_BACKLOG, pending_connections, EAGAIN},
        {"send datagram", LIMIT_DGRAM, datagram_bytes, EMSGSIZE},
        {"sendmsg handles", LIMIT_RIGHTS, passed_handles, EINVAL},
        {"msgsnd bytes", LIMIT_TEXT, message_bytes, EINVAL},
        {"semctl value", LIMIT_SEM, sem_value, ERANGE},
        {"semop count", LIMIT_OPS, sem_operations, E2BIG},
        {"setgroups count", LIMIT_GROUPS, group_count, EINVAL},
        {"dup2 descriptor", LIMIT_FDS, descriptor, EBADF},
        {"open pathname", LIMIT_PATH, pathname, ENAMETOOLONG},
        {"open component", LIMIT_NAME, component, ENAMETOOLONG},
        {"stat links", LIMIT_LINKS, link_count, ELOOP},
        {"spawn arguments", LIMIT_ARGS, arguments, E2BIG},
        {"lazy stack room pages", LIMIT_GUARD, lazy_room, ENOMEM},
    };
    int before = failures;
    for (size_t i = 0; i < sizeof rows / sizeof *rows; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (!pid) {
            for (int delta = -1; delta <= 1; delta++) {
                int n = rows[i].limit + delta, want = delta > 0 ? rows[i].error : 0;
                int got = rows[i].call(n);
                if (got != want) {
                    printf("posix-resources: %s at %d returned %d, expected %d\n", rows[i].name, n, got, want);
                    fflush(stdout);
                    _exit(1);
                }
            }
            _exit(0);
        }
        check(rows[i].name, pid > 0 && reaped(pid, 0));
    }
    if (failures == before) puts("posix-resources: ABI boundaries ok");
}
#undef REQUIRE
