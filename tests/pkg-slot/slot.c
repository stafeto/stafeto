/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/*
 * The probe of the package service's place in a process (sub-project 5, part 3b). Built with
 * -fno-builtin; every result is compared.
 *
 * Started by init with a session from its record: the session answers a LIST and a CLONE. Then
 * it starts itself from its file (/bin/pkg-slot fork), the copy that can fork. That role checks:
 * a forked child has a session of its own (a CLONE the parent made) that answers a LIST, and
 * when the child has ended the parent's session still answers (a child that kept the parent's
 * session would close it); a spawned program has a session; the program a forked child execs
 * keeps it, and the parent's session lives after that child ends; a set-ID program, which the
 * loader starts with a real ID other than the effective one, has a session of the service's own, as the
 * loader verified it with the root of the service: the parent's genuine session is replaced by a
 * new clone charged to the parent (the parent keeps the receipt and the group lock of its own
 * session, which the program must not reach), and a
 * channel of the caller's own in the place (a caller that bypasses the layer, served here as a
 * forged service) is replaced by a new clone and gets no request, where a program that is not
 * set-ID takes the forged channel; a process that is not the superuser is refused INSTALL_BEGIN with NOT_ALLOWED
 * (1201) and the superuser is not. At the end the price of the session in a fork is measured: the
 * time of fork() with and without it, in turns.
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
extern int ps_session(void);
extern int ps_list(void);
extern int ps_begin(void);
extern int ps_clone_ok(void);
extern int ps_buffer(int mode);
extern int ps_fill(void);
extern void ps_hide(int hide);
extern uint64_t ps_ns(void);
extern int stafeto_probe_loader_start(unsigned mode);
extern unsigned stafeto_probe_loader_listen(void);
extern unsigned stafeto_probe_loader_stop(void);

#define NOT_ALLOWED 1201
#define BUSY 1217

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            printf("pkg-slot: check failed at line %d: %s (errno %d)\n", __LINE__,   \
                   #cond, errno);                                                    \
            return 20;                                                               \
        }                                                                            \
    } while (0)

static int run_file(const char *path, const char *role, int *status) {
    char *argv[] = {"pkg-slot", (char *)role, NULL};
    pid_t pid = 0;
    if (posix_spawn(&pid, path, NULL, NULL, argv, environ) != 0) return -1;
    if (waitpid(pid, status, 0) != pid) return -1;
    return 0;
}

static int run(const char *role, int *status) {
    return run_file("/bin/pkg-slot", role, status);
}

/* The requests a forged package service got (the listener's return). */
static void *forged_listener(void *unused) {
    (void)unused;
    return (void *)(unsigned long)stafeto_probe_loader_listen();
}

/* Starts `path` in the role `role` with a channel of the probe's own in the Packages place (mode
 * 8), served here as a forged service. Its exit status goes to `*status`, the requests the forged
 * service got to `*requests`. */
static int forged_run(const char *path, const char *role, int *status, unsigned *requests) {
    pthread_t listener;
    void *count = NULL;
    char *argv[] = {"pkg-slot", (char *)role, NULL};
    pid_t pid = 0;
    CHECK(stafeto_probe_loader_start(8) == 0);
    CHECK(pthread_create(&listener, NULL, forged_listener, NULL) == 0);
    CHECK(posix_spawn(&pid, path, NULL, NULL, argv, environ) == 0);
    CHECK(waitpid(pid, status, 0) == pid);
    CHECK(stafeto_probe_loader_stop() == 0);
    CHECK(pthread_join(listener, &count) == 0);
    *requests = (unsigned)(unsigned long)count;
    return 0;
}

/* The role `forged`: a program that is not set-ID has the forged channel in the place, which
 * answers nothing a LIST needs. */
static int forged_role(void) {
    CHECK(ps_session() == 1);
    CHECK(ps_list() != 0);
    return 0;
}

/* The role `setid-full`, a set-ID program started while a user holds every ordinary place of the
 * service's table of sessions: its session answers (no CLONE, which the full table refuses). */
static int setid_full(void) {
    CHECK(ps_session() == 1);
    CHECK(ps_list() == 0);
    return 0;
}

/* The checks of a process that has a session of its own. */
static int has_session(void) {
    CHECK(ps_session() == 1);
    CHECK(ps_list() == 0);
    CHECK(ps_clone_ok() == 0);
    return 0;
}

static int checks(void) {
    int status = 0;
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) _exit(has_session());
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* The child ended: its session is closed, and the parent's goes on. */
    CHECK(ps_list() == 0);
    printf("pkg-slot: a forked child has a session of its own that answers, the parent's answers after the child ended\n");

    CHECK(run("spawned", &status) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(ps_list() == 0);
    printf("pkg-slot: a spawned program has a session of its own\n");

    CHECK(run_file("/bin/pkg-slot-suid", "setid", &status) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(ps_list() == 0);
    printf("pkg-slot: a set-ID program has a session of the service of its own, a clone of the parent's\n");

    unsigned requests = 0;
    CHECK(forged_run("/bin/pkg-slot", "forged", &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests != 0);
    CHECK(forged_run("/bin/pkg-slot-suid", "setid", &status, &requests) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(requests == 0);
    CHECK(ps_list() == 0);
    printf("pkg-slot: a set-ID program given a forged channel gets a new session of the service and the forgery gets no request\n");

    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        char *argv[] = {"pkg-slot", "execd", NULL};
        execve("/bin/pkg-slot", argv, environ);
        _exit(41);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(ps_list() == 0);
    printf("pkg-slot: exec keeps the session, and the parent's answers after the program ended\n");

    /* The superuser's INSTALL_BEGIN is taken; the same process as user 1000 is refused. */
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (ps_begin() != 0) _exit(50);
        if (setuid(1000) != 0) _exit(51);
        if (ps_begin() != NOT_ALLOWED) _exit(52);
        if (ps_list() != 0) _exit(53); /* a read is open to everyone */
        _exit(0);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("pkg-slot: INSTALL_BEGIN is NOT_ALLOWED for a process that is not the superuser, and taken from the superuser\n");

    /* Two sessions with no identity take the two places for any session; a process that is user
     * 1000, with its identity, is BUSY at the third, and the superuser still has a place. */
    CHECK(ps_buffer(0) == 0);
    CHECK(ps_buffer(0) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        if (setuid(1000) != 0) _exit(60);
        _exit(ps_buffer(1) == BUSY ? 0 : 61);
    }
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(ps_buffer(2) == 0);
    printf("pkg-slot: BUFFER of a process that is user 1000 is BUSY when the places for any session are in use, the superuser still has one\n");

    /* User 1000 fills the table of the service's sessions with clones that each send a request.
     * The superuser's start of a set-ID program meanwhile: the CLONE of its own session for the
     * child still comes (the clones that live are fewer than the table's places), and the
     * verification through the root of the service needs a place for the root and one for the
     * session the program gets: the places the service keeps for the root. */
    int up[2], down[2];
    CHECK(pipe(up) == 0);
    CHECK(pipe(down) == 0);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        char b = 'x';
        close(up[0]);
        close(down[1]);
        if (setuid(1000) != 0) _exit(70);
        int filled = ps_fill();
        if (filled < 100) _exit(71);
        printf("pkg-slot: user 1000 holds %d sessions of the service and the table is full\n", filled);
        if (write(up[1], &b, 1) != 1) _exit(72);
        /* The clones stay until the parent has closed its end. */
        (void)read(down[0], &b, 1);
        _exit(0);
    }
    close(up[1]);
    close(down[0]);
    char got = 0;
    CHECK(read(up[0], &got, 1) == 1);
    int started = run_file("/bin/pkg-slot-suid", "setid-full", &status);
    int setid_status = status;
    close(down[1]);
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(started == 0);
    CHECK(WIFEXITED(setid_status) && WEXITSTATUS(setid_status) == 0);
    close(up[0]);
    printf("pkg-slot: a set-ID program still has its session of the service when user 1000 has filled the table of sessions\n");
    return 0;
}

/* The mean ns the parent spends in fork() (the child's exit and the wait are outside the time),
 * over rounds * per forks; 0 for a failure. */
static uint64_t forks(int rounds, int per) {
    uint64_t total = 0;
    for (int r = 0; r < rounds; r++) {
        for (int i = 0; i < per; i++) {
            uint64_t from = ps_ns();
            pid_t pid = fork();
            if (pid == 0) _exit(0);
            total += ps_ns() - from;
            if (pid < 0) return 0;
            int status = 0;
            if (waitpid(pid, &status, 0) != pid) return 0;
        }
    }
    return total / (uint64_t)(rounds * per);
}

/* The price of the session in a fork: forks with and without it, in turns, mean ns of the call;
 * and a CLONE alone. */
static int price(void) {
    uint64_t with = 0, without = 0;
    forks(1, 8);
    for (int turn = 0; turn < 4; turn++) {
        ps_hide(0);
        uint64_t a = forks(1, 25);
        ps_hide(1);
        uint64_t b = forks(1, 25);
        ps_hide(0);
        CHECK(a != 0 && b != 0);
        with += a;
        without += b;
    }
    with /= 4;
    without /= 4;
    CHECK(ps_session() == 1);
    uint64_t from = ps_ns();
    for (int i = 0; i < 100; i++) CHECK(ps_clone_ok() == 0);
    uint64_t clone = (ps_ns() - from) / 100;
    printf("pkg-slot: fork with the session %llu ns, without it %llu ns, a CLONE alone %llu ns\n",
           (unsigned long long)with, (unsigned long long)without, (unsigned long long)clone);
    return 0;
}

/* The price of the extra request every start makes for the root of the package service (the
 * loader's LoaderRoot): a spawn of a program that returns at once, with the session and without
 * it, in turns, mean ns of the spawn and the wait. */
static uint64_t spawns(int per) {
    uint64_t from = ps_ns();
    for (int i = 0; i < per; i++) {
        int status = 0;
        if (run("null", &status) != 0) return 0;
    }
    return (ps_ns() - from) / (uint64_t)per;
}

static int spawn_price(void) {
    uint64_t with = 0, without = 0;
    spawns(4);
    for (int turn = 0; turn < 4; turn++) {
        ps_hide(0);
        uint64_t a = spawns(10);
        ps_hide(1);
        uint64_t b = spawns(10);
        ps_hide(0);
        CHECK(a != 0 && b != 0);
        with += a;
        without += b;
    }
    printf("pkg-slot: spawn with the session %llu ns, without it %llu ns\n",
           (unsigned long long)(with / 4), (unsigned long long)(without / 4));
    return 0;
}

static int forker(void) {
    CHECK(has_session() == 0);
    CHECK(checks() == 0);
    CHECK(price() == 0);
    CHECK(spawn_price() == 0);
    return 0;
}

static int first(void) {
    CHECK(has_session() == 0);
    printf("pkg-slot: the start gave a session that answers a LIST and a CLONE\n");
    int status = 0;
    CHECK(run("fork", &status) == 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

int main(int argc, char **argv) {
    int status;
    if (argc > 1 && strcmp(argv[1], "null") == 0) return 0;
    if (argc > 1 && strcmp(argv[1], "spawned") == 0) return has_session();
    if (argc > 1 && strcmp(argv[1], "setid") == 0) return has_session();
    if (argc > 1 && strcmp(argv[1], "setid-full") == 0) return setid_full();
    if (argc > 1 && strcmp(argv[1], "forged") == 0) return forged_role();
    if (argc > 1 && strcmp(argv[1], "execd") == 0) return has_session();
    status = argc > 1 && strcmp(argv[1], "fork") == 0 ? forker() : first();
    if (status == 0 && argc == 1) printf("pkg-slot: ok\n");
    return status;
}
