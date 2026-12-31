// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>
#define _GNU_SOURCE 1
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { \
    printf("posix-pty: line %d failed: %s (errno %d)\n", __LINE__, #test, errno); \
    return 1; } } while (0)
extern uint32_t stafeto_pty_description(uint32_t fd);
extern uint32_t stafeto_pty_query(uint32_t fd, uint32_t description);
extern void stafeto_pty_action_packet(uint32_t mode);
extern uint64_t stafeto_pty_action_result(void);
extern int stafeto_pty_clone_full(uint32_t fd);
extern void stafeto_pty_clone_clear(void);
#ifdef PTY_CLONE_STEPS
extern int stafeto_pty_clone_stats(uint32_t fd);
#endif

struct pair { int master, slave; char name[32]; };
static int make_pair(struct pair *p) {
    p->master = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(p->master >= 0 && grantpt(p->master) == 0);
    const char *name = ptsname(p->master);
    CHECK(name && strlen(name) < sizeof p->name);
    strcpy(p->name, name);
    CHECK(unlockpt(p->master) == 0);
    p->slave = open(p->name, O_RDWR | O_NOCTTY);
    CHECK(p->slave >= 0 && isatty(p->slave) == 1);
    return 0;
}
static int raw_slave(int fd, int local) {
    struct termios t;
    CHECK(tcgetattr(fd, &t) == 0);
    t.c_iflag = 0; t.c_oflag = 0; t.c_lflag = 0;
    t.c_cflag = (t.c_cflag & ~CLOCAL) | (local ? CLOCAL : 0);
    t.c_cc[VMIN] = 1; t.c_cc[VTIME] = 0;
    CHECK(tcsetattr(fd, TCSANOW, &t) == 0);
    return 0;
}
static int close_pair(struct pair *p) {
    CHECK(close(p->slave) == 0 && close(p->master) == 0);
    return 0;
}
static int pause_ms(long ms) {
    struct timespec delay = {ms / 1000, ms % 1000 * 1000000};
    while (nanosleep(&delay, &delay) < 0) CHECK(errno == EINTR);
    return 0;
}
static int read_byte(int fd, char *byte) {
    ssize_t got;
    do { got = read(fd, byte, 1); } while (got < 0 && errno == EINTR);
    CHECK(got == 1);
    return 0;
}
static int wait_ok(pid_t pid) {
    int status;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    CHECK(got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

static int getter_paths(int fd) {
    struct termios direct, generic;
    CHECK(tcgetattr(fd, &direct) == 0 && ioctl(fd, TCGETS, &generic) == 0);
    CHECK(direct.c_iflag == generic.c_iflag && direct.c_oflag == generic.c_oflag);
    CHECK(direct.c_cflag == generic.c_cflag && direct.c_lflag == generic.c_lflag);
    CHECK(direct.c_line == 0 && generic.c_line == 0);
    CHECK(memcmp(direct.c_cc, generic.c_cc, NCCS) == 0);
    CHECK(cfgetispeed(&direct) == cfgetispeed(&generic));
    CHECK(cfgetospeed(&direct) == cfgetospeed(&generic));
    errno = 0; CHECK(tcgetattr(fd, NULL) == -1 && errno == EFAULT);
    errno = 0; CHECK(ioctl(fd, TCGETS, NULL) == -1 && errno == EFAULT);
    return 0;
}

static int names_grants(void) {
    struct pair p;
    p.master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    CHECK(p.master >= 0 && (fcntl(p.master, F_GETFD) & FD_CLOEXEC));
    CHECK(grantpt(p.master) == 0);
    const char *name = ptsname(p.master);
    CHECK(name && strlen(name) < sizeof p.name); strcpy(p.name, name);
    errno = 0; CHECK(open(p.name, O_RDWR | O_NOCTTY) == -1);
    CHECK(unlockpt(p.master) == 0);
    p.slave = open(p.name, O_RDWR | O_NOCTTY); CHECK(p.slave >= 0);
    struct stat st;
    CHECK(fstat(p.slave, &st) == 0 && S_ISCHR(st.st_mode));
    CHECK(st.st_uid == getuid() && (st.st_mode & 0777) == 0620);
    CHECK(seteuid(1000) == 0 && getuid() == 0 && geteuid() == 1000);
    CHECK(grantpt(p.master) == 0);
    CHECK(seteuid(0) == 0 && fstat(p.slave, &st) == 0 && st.st_uid == 0);
    CHECK((st.st_mode & 0777) == 0620);
    CHECK(getter_paths(p.master) == 0 && getter_paths(p.slave) == 0);
    struct termios saved, changed;
    CHECK(tcgetattr(p.slave, &saved) == 0);
    changed = saved;
    changed.c_cc[VMIN] = 7;
    CHECK(cfsetispeed(&changed, B9600) == 0);
    CHECK(tcsetattr(p.slave, TCSANOW, &changed) == 0);
    CHECK(getter_paths(p.master) == 0 && getter_paths(p.slave) == 0);
    struct termios observed;
    CHECK(tcgetattr(p.slave, &observed) == 0 && observed.c_cc[VMIN] == 7);
    CHECK(cfgetispeed(&observed) == B9600);
    CHECK(tcsetattr(p.slave, TCSANOW, &saved) == 0);
    errno = 0; CHECK(grantpt(-1) == -1 && errno == EBADF);
    int pipefd[2]; CHECK(pipe(pipefd) == 0);
    errno = 0; CHECK(grantpt(pipefd[0]) == -1 && errno == EINVAL);
    errno = 0; CHECK(grantpt(p.slave) == -1 && errno == EINVAL);
    CHECK(close(pipefd[0]) == 0 && close(pipefd[1]) == 0);
    CHECK(close_pair(&p) == 0);
    printf("posix-pty: names, lock and real UID grant ok\n");
    return 0;
}

static int flags_refs(void) {
    struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
    int alias = dup(p.master); CHECK(alias >= 0);
    CHECK(fcntl(alias, F_SETFL, O_NONBLOCK) == 0);
    CHECK((fcntl(p.master, F_GETFL) & O_NONBLOCK) != 0);
    int sync[2], release[2]; CHECK(pipe(sync) == 0 && pipe(release) == 0);
    pid_t child = fork(); CHECK(child >= 0);
    if (child == 0) {
        CHECK(close(sync[0]) == 0 && close(release[1]) == 0 && close(p.slave) == 0 && close(alias) == 0);
        CHECK((fcntl(p.master, F_GETFL) & O_NONBLOCK) != 0);
        CHECK(fcntl(p.master, F_SETFL, 0) == 0 && write(sync[1], "r", 1) == 1);
        char command; CHECK(read_byte(release[0], &command) == 0 && command == 'q');
        _exit(0); /* Gone releases this child's last master hold. */
    }
    CHECK(close(sync[1]) == 0 && close(release[0]) == 0);
    char c; CHECK(read(sync[0], &c, 1) == 1 && c == 'r');
    CHECK((fcntl(alias, F_GETFL) & O_NONBLOCK) == 0);
    CHECK(close(p.master) == 0 && close(alias) == 0);
    struct pollfd f = {p.slave, POLLIN | POLLOUT, 0};
    CHECK(poll(&f, 1, 0) == 1 && (f.revents & POLLHUP) == 0 && (f.revents & POLLOUT));
    CHECK(write(release[1], "q", 1) == 1 && wait_ok(child) == 0);
    f.events = POLLIN; f.revents = 0; CHECK(poll(&f, 1, 1000) == 1 && f.revents == (POLLIN | POLLERR | POLLHUP));
    CHECK(read(p.slave, &c, 1) == 0);
    errno = 0; CHECK(write(p.slave, "x", 1) == -1 && errno == EIO);
    f.events = 0; f.revents = 0;
    CHECK(poll(&f, 1, 0) == 1 && f.revents == (POLLERR | POLLHUP));
    CHECK(close(p.slave) == 0 && close(sync[0]) == 0 && close(release[1]) == 0);
    printf("posix-pty: shared flags, dup/fork and Gone disconnect ok\n");
    return 0;
}

static int discard_disconnect(void) {
    struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
    CHECK(write(p.master, "discard", 7) == 7);
    struct pollfd f = {p.slave, POLLIN, 0};
    CHECK(poll(&f, 1, 0) == 1 && f.revents == POLLIN);
    CHECK(close(p.master) == 0);
    char data[16]; CHECK(read(p.slave, data, sizeof data) == 0);
    f.events = POLLIN | POLLOUT; f.revents = 0;
    CHECK(poll(&f, 1, 0) == 1 && f.revents == (POLLIN | POLLERR | POLLHUP));
    CHECK(close(p.slave) == 0);
    printf("posix-pty: input discarded and no output readiness after disconnect\n");
    return 0;
}

struct waiting { int fd, read_call; int entered, done; ssize_t result; short ready; };
static void *waiter(void *data) {
    struct waiting *w = data;
    __atomic_store_n(&w->entered, 1, __ATOMIC_RELEASE);
    if (w->read_call) { char c; w->result = read(w->fd, &c, 1); }
    else { struct pollfd p = {w->fd, POLLIN, 0}; w->result = poll(&p, 1, 2000); w->ready = p.revents; }
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    return NULL;
}
static int armed_disconnect(void) {
    for (int read_call = 0; read_call < 2; read_call++) {
        struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
        struct waiting w = {.fd = p.slave, .read_call = read_call};
        pthread_t thread; CHECK(pthread_create(&thread, NULL, waiter, &w) == 0);
        while (!__atomic_load_n(&w.entered, __ATOMIC_ACQUIRE)) CHECK(pause_ms(1) == 0);
        CHECK(pause_ms(10) == 0 && __atomic_load_n(&w.done, __ATOMIC_ACQUIRE) == 0);
        CHECK(close(p.master) == 0 && pthread_join(thread, NULL) == 0);
        if (read_call) CHECK(w.result == 0);
        else CHECK(w.result == 1 && w.ready == (POLLIN | POLLERR | POLLHUP));
        CHECK(close(p.slave) == 0);
    }
    printf("posix-pty: waiting read and Watch complete on disconnect\n");
    return 0;
}

static int ring_and_input(void) {
    struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
    CHECK(fcntl(p.slave, F_SETFL, O_NONBLOCK) == 0);
    char output[8192], input[1024]; memset(output, 'q', sizeof output);
    ssize_t amount = write(p.slave, output, sizeof output);
    CHECK(amount > 0 && amount < (ssize_t)sizeof output);
    errno = 0; CHECK(write(p.slave, "z", 1) == -1 && errno == EAGAIN);
    struct pollfd ready = {p.master, POLLIN, 0};
    CHECK(poll(&ready, 1, 0) == 1 && (ready.revents & POLLIN));
    ssize_t total = 0;
    while (total < amount) {
        ssize_t n = read(p.master, input, sizeof input); CHECK(n > 0 && n <= amount - total);
        for (ssize_t i = 0; i < n; i++) CHECK(input[i] == 'q');
        total += n;
    }
    CHECK(tcdrain(p.slave) == 0);
    CHECK(write(p.master, "bytes", 5) == 5 && read(p.slave, input, sizeof input) == 5);
    CHECK(memcmp(input, "bytes", 5) == 0);
    CHECK(write(p.master, "discard", 7) == 7 && tcflush(p.slave, TCIFLUSH) == 0);
    errno = 0; CHECK(read(p.slave, input, 1) == -1 && errno == EAGAIN);
    CHECK(close_pair(&p) == 0);
    printf("posix-pty: bounded output, partial write, input and flush ok\n");
    return 0;
}

static volatile sig_atomic_t hup_count, cont_count, winch_count, ttou_count;
static void caught(int signal) {
    if (signal == SIGHUP) hup_count++;
    if (signal == SIGCONT) cont_count++;
    if (signal == SIGWINCH) winch_count++;
    if (signal == SIGTTOU) ttou_count++;
}
static int install_signals(void) {
    struct sigaction a = {.sa_handler = caught}; sigemptyset(&a.sa_mask);
    CHECK(sigaction(SIGHUP, &a, NULL) == 0 && sigaction(SIGCONT, &a, NULL) == 0);
    CHECK(sigaction(SIGWINCH, &a, NULL) == 0 && sigaction(SIGTTOU, &a, NULL) == 0);
    hup_count = 0; cont_count = 0; winch_count = 0; ttou_count = 0; return 0;
}
static int controller_disconnect(int local) {
    struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, local) == 0);
    int ready[2], command[2]; CHECK(pipe(ready) == 0 && pipe(command) == 0);
    pid_t controller = fork(); CHECK(controller >= 0);
    if (controller == 0) {
        CHECK(close(p.master) == 0 && close(ready[0]) == 0 && close(command[1]) == 0);
        CHECK(setsid() == getpid() && install_signals() == 0);
        CHECK(ioctl(p.slave, TIOCSCTTY, 0) == 0 && tcgetsid(p.slave) == getpid());
        int foreground_command[2]; CHECK(pipe(foreground_command) == 0);
        pid_t fg = fork(); CHECK(fg >= 0);
        if (fg == 0) {
            CHECK(setpgid(0, 0) == 0 && install_signals() == 0);
            CHECK(close(foreground_command[1]) == 0);
            char c; CHECK(read_byte(foreground_command[0], &c) == 0);
            CHECK(hup_count == 0 && cont_count == 0);
            _exit(0);
        }
        CHECK(close(foreground_command[0]) == 0 && setpgid(fg, fg) == 0);
        CHECK(tcsetpgrp(p.slave, fg) == 0 && tcgetpgrp(p.slave) == fg);
        CHECK(write(ready[1], "r", 1) == 1);
        char c; CHECK(read_byte(command[0], &c) == 0);
        CHECK(pause_ms(20) == 0);
        /* A SIGHUP that is due may come after a stall of the host. */
        for (int i = 0; !local && i < 1000 && hup_count == 0; i++) CHECK(pause_ms(5) == 0);
        printf("posix-pty: controller %d SID %d fg %d local %d HUP %d CONT %d\n", getpid(), getsid(0), fg, local, hup_count, cont_count);
        CHECK(hup_count == (local ? 0 : 1) && cont_count == 0);
        CHECK(write(foreground_command[1], "q", 1) == 1 && wait_ok(fg) == 0);
        errno = 0; CHECK(tcgetsid(p.slave) == -1 && errno == ENOTTY);
        _exit(0);
    }
    CHECK(close(ready[1]) == 0 && close(command[0]) == 0);
    char c; CHECK(read(ready[0], &c, 1) == 1 && c == 'r');
    CHECK(close(p.master) == 0 && write(command[1], "q", 1) == 1 && wait_ok(controller) == 0);
    CHECK(close(p.slave) == 0 && close(ready[0]) == 0 && close(command[1]) == 0);
    printf("posix-pty: CLOCAL=%d controller PID=SID HUP target ok\n", local);
    return 0;
}

static int limits_and_generation(void) {
    int masters[8];
    for (unsigned i = 0; i < 8; i++) { masters[i] = posix_openpt(O_RDWR | O_NOCTTY); CHECK(masters[i] >= 0); }
    errno = 0; CHECK(posix_openpt(O_RDWR | O_NOCTTY) == -1 && errno == EAGAIN);
    for (unsigned i = 0; i < 8; i++) CHECK(close(masters[i]) == 0);
    struct pair old; CHECK(make_pair(&old) == 0);
    uint32_t old_id = stafeto_pty_description((uint32_t)old.slave);
    CHECK(old_id != UINT32_MAX && stafeto_pty_query((uint32_t)old.slave, old_id) == 0);
    CHECK(close_pair(&old) == 0);
    struct pair fresh; CHECK(make_pair(&fresh) == 0);
    uint32_t new_id = stafeto_pty_description((uint32_t)fresh.slave);
    CHECK(new_id != old_id && (new_id & 255) == (old_id & 255));
    CHECK(stafeto_pty_query((uint32_t)fresh.slave, new_id) == 0);
    uint32_t stale = stafeto_pty_query((uint32_t)fresh.slave, old_id);
    CHECK(stale == 809);
    CHECK(tcgetattr(fresh.slave, &(struct termios){0}) == 0);
    CHECK(close_pair(&fresh) == 0);
    printf("posix-pty: eight instances, description reuse and stale status %u ok\n", stale);
    return 0;
}

static int same_size(struct winsize a, struct winsize b) {
    return a.ws_row == b.ws_row && a.ws_col == b.ws_col && a.ws_xpixel == b.ws_xpixel && a.ws_ypixel == b.ws_ypixel;
}

static int window_sizes(void) {
    struct pair p; CHECK(make_pair(&p) == 0);
    struct winsize size = {0}, got;
    CHECK(tcgetwinsize(p.master, &got) == 0 && same_size(got, size));
    size = (struct winsize){24, 80, 640, 480};
    CHECK(tcsetwinsize(p.master, &size) == 0 && tcgetwinsize(p.slave, &got) == 0 && same_size(got, size));
    size = (struct winsize){32, 100, 65535, 65534};
    CHECK(tcsetwinsize(p.slave, &size) == 0 && tcgetwinsize(p.master, &got) == 0 && same_size(got, size));
    errno = 0; CHECK(tcgetwinsize(-1, &got) == -1 && errno == EBADF);
    errno = 0; CHECK(tcsetwinsize(-1, &size) == -1 && errno == EBADF);
    int fds[2]; CHECK(pipe(fds) == 0);
    errno = 0; CHECK(tcgetwinsize(fds[0], &got) == -1 && errno == ENOTTY);
    errno = 0; CHECK(tcsetwinsize(fds[1], &size) == -1 && errno == ENOTTY);
    CHECK(close(fds[0]) == 0 && close(fds[1]) == 0 && close_pair(&p) == 0);
    CHECK(make_pair(&p) == 0 && tcgetwinsize(p.slave, &got) == 0 && same_size(got, (struct winsize){0}));
    CHECK(close_pair(&p) == 0);

    CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
    int ready[2], command[2]; CHECK(pipe(ready) == 0 && pipe(command) == 0);
    pid_t controller = fork(); CHECK(controller >= 0);
    if (controller == 0) {
        CHECK(close(p.master) == 0 && close(ready[0]) == 0 && close(command[1]) == 0);
        CHECK(setsid() == getpid() && install_signals() == 0 && ioctl(p.slave, TIOCSCTTY, 0) == 0);
        CHECK(tcsetpgrp(p.slave, getpgrp()) == 0);
        int start[2]; CHECK(pipe(start) == 0);
        pid_t bg = fork(); CHECK(bg >= 0);
        if (bg == 0) {
            CHECK(setpgid(0, 0) == 0 && install_signals() == 0 && close(start[1]) == 0);
            char c; CHECK(read_byte(start[0], &c) == 0);
            sigset_t blocked, old; sigemptyset(&blocked); sigaddset(&blocked, SIGTTOU);
            CHECK(sigprocmask(SIG_BLOCK, &blocked, &old) == 0);
            struct winsize changed = {32, 100, 0, 0}, observed;
            CHECK(tcsetwinsize(p.slave, &changed) == 0 && ttou_count == 0);
            CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
            struct winsize refused = {33, 101, 0, 0};
            errno = 0; CHECK(tcsetwinsize(p.slave, &refused) == -1 && errno == EINTR && ttou_count == 1);
            CHECK(tcgetwinsize(p.slave, &observed) == 0 && same_size(observed, changed));
            CHECK(winch_count == 0 && hup_count == 0 && cont_count == 0);
            _exit(0);
        }
        CHECK(close(start[0]) == 0 && setpgid(bg, bg) == 0);
        CHECK(write(ready[1], "r", 1) == 1);
        char c; CHECK(read_byte(command[0], &c) == 0);
        CHECK(winch_count == 1 && ttou_count == 0);
        CHECK(write(start[1], "q", 1) == 1 && wait_ok(bg) == 0);
        CHECK(winch_count == 2 && ttou_count == 0 && hup_count == 0 && cont_count == 0);
        _exit(0);
    }
    CHECK(close(ready[1]) == 0 && close(command[0]) == 0);
    char c; CHECK(read_byte(ready[0], &c) == 0);
    size = (struct winsize){24, 80, 0, 0};
    CHECK(tcsetwinsize(p.master, &size) == 0 && pause_ms(20) == 0);
    CHECK(tcsetwinsize(p.master, &size) == 0 && pause_ms(20) == 0);
    CHECK(write(command[1], "q", 1) == 1 && wait_ok(controller) == 0);
    CHECK(close(ready[0]) == 0 && close(command[1]) == 0 && close_pair(&p) == 0);
    printf("posix-pty: window size roundtrip, exact WINCH target and background setters ok\n");
    return 0;
}

static int spawned_slave(void) {
    struct stat st;
    CHECK(isatty(10) == 1 && fstat(10, &st) == 0 && S_ISCHR(st.st_mode));
    CHECK(st.st_uid == getuid() && (st.st_mode & 0777) == 0620);
    errno = 0; CHECK(fcntl(9, F_GETFD) == -1 && errno == EBADF);
    char c; CHECK(read_byte(10, &c) == 0 && c == 's');
    CHECK(write(10, "r", 1) == 1 && close(10) == 0);
    return 0;
}

static int all_master_places(void) {
    int masters[8];
    for (unsigned i = 0; i < 8; i++) { masters[i] = posix_openpt(O_RDWR | O_NOCTTY); CHECK(masters[i] >= 0); }
    for (unsigned i = 0; i < 8; i++) CHECK(close(masters[i]) == 0);
    return 0;
}

static int refused_actions(posix_spawn_file_actions_t *actions, uint32_t mode) {
    char *args[] = {"posix-pty", "spawn-empty", NULL}, *env[] = {NULL};
    pid_t child;
    stafeto_pty_action_packet(mode);
    int error = posix_spawn(&child, "/bin/posix-pty", actions, NULL, args, env);
    uint64_t response = stafeto_pty_action_result();
    stafeto_pty_action_packet(0);
    printf("posix-pty: action mode %u returned %d, method %u status %u\n", mode, error, (uint32_t)(response >> 32), (uint32_t)response);
    CHECK(error == EIO && all_master_places() == 0);
    return 0;
}

static int spawn_actions(void) {
    struct pair p; CHECK(make_pair(&p) == 0 && raw_slave(p.slave, 1) == 0);
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_addclose(&actions, p.master) == 0);
    CHECK(posix_spawn_file_actions_addclose(&actions, p.slave) == 0);
    CHECK(posix_spawn_file_actions_addopen(&actions, 9, p.name, O_RDWR | O_NOCTTY, 0) == 0);
    CHECK(posix_spawn_file_actions_adddup2(&actions, 9, 10) == 0);
    CHECK(posix_spawn_file_actions_addclose(&actions, 9) == 0);
    char *slave_args[] = {"posix-pty", "spawn-slave", NULL}, *env[] = {NULL};
    pid_t child;
    CHECK(write(p.master, "s", 1) == 1);
    stafeto_pty_action_packet(5);
    int spawned = posix_spawn(&child, "/bin/posix-pty", &actions, NULL, slave_args, env);
    uint64_t response = stafeto_pty_action_result();
    stafeto_pty_action_packet(0);
    printf("posix-pty: slave action spawn returned %d, method %u status %u\n", spawned, (uint32_t)(response >> 32), (uint32_t)response);
    CHECK(spawned == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0 && wait_ok(child) == 0);
    char c; CHECK(read_byte(p.master, &c) == 0 && c == 'r');
    CHECK(close_pair(&p) == 0);

    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    for (unsigned i = 0; i < 32; i++) {
        CHECK(posix_spawn_file_actions_addopen(&actions, 9, "/dev/ptmx", O_RDWR | O_NOCTTY, 0) == 0);
        CHECK(posix_spawn_file_actions_addclose(&actions, 9) == 0);
    }
    char *empty_args[] = {"posix-pty", "spawn-empty", NULL};
    CHECK(posix_spawn(&child, "/bin/posix-pty", &actions, NULL, empty_args, env) == 0);
    CHECK(wait_ok(child) == 0 && all_master_places() == 0);
    CHECK(refused_actions(&actions, 1) == 0 && refused_actions(&actions, 3) == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0);

    /* A temporary master remains live when packet two is rejected. */
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_addopen(&actions, 11, "/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC, 0) == 0);
    for (unsigned i = 0; i < 31; i++) {
        CHECK(posix_spawn_file_actions_addopen(&actions, 9, "/dev/console", O_RDWR | O_NOCTTY, 0) == 0);
        CHECK(posix_spawn_file_actions_addclose(&actions, 9) == 0);
    }
    CHECK(refused_actions(&actions, 2) == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0);

    /* A missing action packet must leave an unresolved exported token. */
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_addopen(&actions, 9, "/dev/ptmx", O_RDWR | O_NOCTTY, 0) == 0);
    CHECK(refused_actions(&actions, 4) == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0);
    printf("posix-pty: spawn alias and 32 transient master actions ok\n");
    printf("posix-pty: four invalid own action packets reject and release all master places\n");
    return 0;
}

static int clone_chain_count;
/* The chain fills the 320 places of the table, and an exit status holds 255:
 * the child ends with the count less this. */
#define CLONE_COUNT_BASE 100
#define CLONE_COUNT_LEAST 300
static int clone_full_table(void) {
    struct pair p;
    CHECK(make_pair(&p) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        if (close(p.master) != 0 || close(p.slave) != 0) _exit(70);
        for (int i = 0; i < 3; i++) if (close(i) != 0) _exit(71);
        int fds[32];
        for (unsigned i = 0; i < 32; i++) {
            fds[i] = open(p.name, O_RDWR | O_NOCTTY);
            if (fds[i] < 0) _exit(72);
        }
        int used = stafeto_pty_clone_full(fds[0]);
        if (used < CLONE_COUNT_LEAST) { stafeto_pty_clone_clear(); _exit(73); }
        pid_t grandchild = fork();
        if (grandchild < 0) { stafeto_pty_clone_clear(); _exit(74); }
        if (grandchild == 0) {
            for (unsigned i = 0; i < 32; i++) {
                struct stat info;
                struct termios attributes;
                if (!isatty(fds[i]) || fstat(fds[i], &info) != 0 || !S_ISCHR(info.st_mode) || tcgetattr(fds[i], &attributes) != 0) _exit(75);
            }
            _exit(0);
        }
        int status;
        pid_t waited;
        do { waited = waitpid(grandchild, &status, 0); } while (waited < 0 && errno == EINTR);
        stafeto_pty_clone_clear();
        if (waited != grandchild || !WIFEXITED(status) || WEXITSTATUS(status) != 0) _exit(76);
        for (unsigned i = 0; i < 32; i++) if (close(fds[i]) != 0) _exit(77);
        _exit(used - CLONE_COUNT_BASE);
    }
    int status;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    CHECK(waited == child && WIFEXITED(status) && WEXITSTATUS(status) >= CLONE_COUNT_LEAST - CLONE_COUNT_BASE);
    clone_chain_count = WEXITSTATUS(status) + CLONE_COUNT_BASE;
    CHECK(close_pair(&p) == 0);
#ifndef PTY_CLONE_STEPS
    printf("posix-pty: 32 real descriptions survive a late fork after %d chain clones of a full table and its refusal\n", clone_chain_count);
#endif
    return 0;
}

#include "ash-dialog.c"

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "ash-worker") == 0) return pty_ash_worker();
    if (argc == 2 && strcmp(argv[1], "ash-link") == 0) return pty_ash_link();
    if (argc == 2 && strcmp(argv[1], "spawn-slave") == 0) return spawned_slave();
    if (argc == 2 && strcmp(argv[1], "spawn-empty") == 0) {
        errno = 0; CHECK(fcntl(9, F_GETFD) == -1 && errno == EBADF);
        return 0;
    }
    /* The file-loaded image supplies the region map used by fork. */
    if (argc == 1) {
#ifdef PTY_CLONE_STEPS
        char *next[] = {"posix-pty", "clone-loaded", NULL}, *env[] = {NULL};
#else
        char *next[] = {"posix-pty", "loaded", NULL}, *env[] = {NULL};
#endif
        execve("/bin/posix-pty", next, env); CHECK(0);
    }
#ifdef PTY_CLONE_STEPS
    CHECK(argc == 2 && strcmp(argv[1], "clone-loaded") == 0);
    CHECK(clone_full_table() == 0 && pause_ms(20) == 0);
    CHECK(stafeto_pty_clone_stats(0) == 0);
    printf("posix-pty: 32 real descriptions, %d retained chain clones and a late fork checked\n", clone_chain_count);
    printf("posix-pty: ok\n");
    return 0;
#endif
    CHECK(names_grants() == 0 && flags_refs() == 0 && discard_disconnect() == 0 && armed_disconnect() == 0);
    CHECK(ring_and_input() == 0 && controller_disconnect(0) == 0 && controller_disconnect(1) == 0);
    CHECK(limits_and_generation() == 0);
    CHECK(spawn_actions() == 0);
    CHECK(window_sizes() == 0);
    CHECK(clone_full_table() == 0);
    CHECK(pty_ash_dialog(1) == 0);
    CHECK(pty_ash_dialog(0) == 0);
    printf("posix-pty: ok\n");
    /* The line reaches the console before the process ends: the harness
     * stops on the end of the process. */
    fflush(stdout);
    CHECK(pause_ms(20) == 0);
    return 0;
}
