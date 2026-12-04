/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* flock: advisory locks of a whole file, owned by the open file description (flock(2)). */

#include "fdx.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PATH "/tmp/fdx-flock"

/* A new open file description of the file. */
static int open_file(void) { return open(PATH, O_RDWR); }

/* 0 when the call took the lock, else the errno. */
static int attempt(int fd, int operation) {
    return flock(fd, operation) == 0 ? 0 : errno;
}

/* True when a nonblocking request for `operation` is refused with EWOULDBLOCK. */
static int refused(int fd, int operation) {
    return attempt(fd, operation | LOCK_NB) == EWOULDBLOCK;
}

static int exited_ok(pid_t pid) {
    int status = 0;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void ex_nb_other_open(void) {
    int a = open_file(), b = open_file(), ok = 0;
    if (a >= 0 && b >= 0) {
        ok = flock(a, LOCK_EX | LOCK_NB) == 0;
        /* Another open file description of the same file conflicts, in the same process too. */
        ok = ok && refused(b, LOCK_EX) && refused(b, LOCK_SH);
        ok = ok && flock(a, LOCK_UN) == 0 && attempt(b, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    row("flock.ex-nb-other-open", ok);
}

/* A duplicate shares the lock; a child of fork uses the duplicate and changes the lock of the
 * parent (an owner by process would see a stranger). */
static void dup_shares(void) {
    int a = open_file(), b = open_file(), d = -1, ok = 0;
    if (a >= 0 && b >= 0 && flock(a, LOCK_EX) == 0 && (d = dup(a)) >= 0) {
        /* The duplicate asks for what the description holds already. */
        ok = attempt(d, LOCK_EX | LOCK_NB) == 0 && refused(b, LOCK_SH);
        pid_t pid = ok ? fork() : -1;
        if (pid == 0) _exit(flock(d, LOCK_SH | LOCK_NB) == 0 ? 0 : 1);
        ok = ok && pid > 0 && exited_ok(pid);
        /* The child made the shared lock of the description: a second reader joins at once,
         * a writer waits. */
        ok = ok && attempt(b, LOCK_SH | LOCK_NB) == 0 && refused(b, LOCK_EX);
        ok = ok && flock(b, LOCK_UN) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (d >= 0) close(d);
    row("flock.dup-shares", ok);
}

/* A child of fork holds the same description: its exit leaves the lock, its unlock takes it. */
static void fork_shares(void) {
    int a = open_file(), b = open_file(), ok = 0;
    if (a >= 0 && b >= 0 && flock(a, LOCK_EX) == 0) {
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        ok = pid > 0 && exited_ok(pid) && refused(b, LOCK_EX);
        pid = ok ? fork() : -1;
        if (pid == 0) _exit(flock(a, LOCK_UN) == 0 ? 0 : 1);
        ok = ok && pid > 0 && exited_ok(pid);
        ok = ok && attempt(b, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    row("flock.fork-shares", ok);
}

static void unlock_by_duplicate(void) {
    int a = open_file(), b = open_file(), d = -1, ok = 0;
    if (a >= 0 && b >= 0 && flock(a, LOCK_EX) == 0 && (d = dup(a)) >= 0) {
        ok = refused(b, LOCK_EX) && flock(d, LOCK_UN) == 0;
        ok = ok && attempt(b, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (d >= 0) close(d);
    row("flock.unlock-by-duplicate", ok);
}

/* The lock ends with the last descriptor of the description; the first close leaves it. */
static void last_close_releases(void) {
    int a = open_file(), b = open_file(), d = -1, ok = 0;
    if (a >= 0 && b >= 0 && flock(a, LOCK_EX) == 0 && (d = dup(a)) >= 0) {
        close(a);
        a = -1;
        ok = refused(b, LOCK_EX);
        close(d);
        d = -1;
        ok = ok && attempt(b, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (d >= 0) close(d);
    row("flock.last-close-releases", ok);
}

/* Separate opens are separate owners: readers share, a writer waits for all of them. */
static void open_independent(void) {
    int a = open_file(), b = open_file(), c = open_file(), ok = 0;
    if (a >= 0 && b >= 0 && c >= 0) {
        ok = flock(a, LOCK_SH) == 0 && flock(b, LOCK_SH) == 0 && refused(c, LOCK_EX);
        close(a);
        a = -1;
        ok = ok && refused(c, LOCK_EX);
        close(b);
        b = -1;
        ok = ok && attempt(c, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (c >= 0) close(c);
    row("flock.open-independent", ok);
}

static int record_lock(int fd, int command, short type) {
    struct flock l;
    memset(&l, 0, sizeof l);
    l.l_type = type;
    l.l_whence = SEEK_SET;
    return fcntl(fd, command, &l) == 0;
}

/* flock and fcntl locks of one file do not see each other, in either direction. */
static void vs_fcntl_independent(void) {
    int a = open_file(), b = open_file(), c = open_file(), ok = 0;
    if (a >= 0 && b >= 0 && c >= 0) {
        /* A flock held, the record locks of another description go on. */
        ok = flock(a, LOCK_EX) == 0;
        ok = ok && record_lock(b, F_SETLK, F_WRLCK) && record_lock(b, F_SETLK, F_UNLCK);
        ok = ok && record_lock(b, F_OFD_SETLK, F_WRLCK) && record_lock(b, F_OFD_SETLK, F_UNLCK);
        /* A record lock held, the flock of the other description goes on. */
        ok = ok && flock(a, LOCK_UN) == 0 && record_lock(b, F_OFD_SETLK, F_WRLCK);
        ok = ok && attempt(c, LOCK_EX | LOCK_NB) == 0 && flock(c, LOCK_UN) == 0;
        ok = ok && record_lock(b, F_OFD_SETLK, F_UNLCK) && record_lock(b, F_SETLK, F_WRLCK);
        ok = ok && attempt(c, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (c >= 0) close(c);
    row("flock.vs-fcntl-independent", ok);
}

static volatile sig_atomic_t hit;
static void on_signal(int number) {
    (void)number;
    hit = 1;
}

/* A signal ends the wait for the lock with EINTR (no SA_RESTART). The parent signals until the
 * child is out: a signal that comes before the child waits only runs its handler. */
static void eintr(void) {
    int a = open_file(), ready[2], ok = 0;
    if (a >= 0 && pipe(ready) == 0 && flock(a, LOCK_EX) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            struct sigaction sa;
            memset(&sa, 0, sizeof sa);
            sa.sa_handler = on_signal;
            sigemptyset(&sa.sa_mask);
            int b = open_file();
            if (b < 0 || sigaction(SIGUSR1, &sa, NULL) != 0) _exit(2);
            alarm(60);
            char c = 'r';
            if (write(ready[1], &c, 1) != 1) _exit(3);
            int r = flock(b, LOCK_EX);
            _exit(r == -1 && errno == EINTR && hit ? 0 : 1);
        }
        if (pid > 0) {
            char c;
            int status = 0, done = 0;
            if (read(ready[0], &c, 1) == 1) {
                struct timespec t = {0, 5 * 1000000L};
                for (int i = 0; i < 2000 && !done; i++) {
                    kill(pid, SIGUSR1);
                    nanosleep(&t, NULL);
                    done = waitpid(pid, &status, WNOHANG) == pid;
                }
            }
            if (!done) {
                kill(pid, SIGKILL);
                waitpid(pid, &status, 0);
            }
            ok = done && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        close(ready[0]);
        close(ready[1]);
    }
    if (a >= 0) close(a);
    row("flock.eintr", ok);
}

/* A blocked request waits for the unlock and then holds the lock. The wait is observed through
 * a pipe: the child tells when it holds the lock, and the parent looks, with a bound, that it
 * did not before the unlock. */
static void wait_then_get(void) {
    int a = open_file(), ready[2], got[2], ok = 0;
    if (a >= 0 && pipe(ready) == 0 && pipe(got) == 0 && flock(a, LOCK_EX) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            int b = open_file();
            char c = 'r';
            if (b < 0 || write(ready[1], &c, 1) != 1) _exit(2);
            alarm(60);
            if (flock(b, LOCK_EX) != 0) _exit(1);
            c = 'g';
            _exit(write(got[1], &c, 1) == 1 ? 0 : 3);
        }
        if (pid > 0) {
            char c;
            struct pollfd p = {got[0], POLLIN, 0};
            ok = read(ready[0], &c, 1) == 1;
            /* Nothing yet: the lock is still the parent's. */
            ok = ok && poll(&p, 1, 100) == 0;
            ok = ok && flock(a, LOCK_UN) == 0;
            p.revents = 0;
            ok = ok && poll(&p, 1, 20000) == 1 && read(got[0], &c, 1) == 1 && c == 'g';
            if (!ok) kill(pid, SIGKILL);
            int status = 0;
            ok = waitpid(pid, &status, 0) == pid && ok && WIFEXITED(status) &&
                 WEXITSTATUS(status) == 0;
        }
        close(ready[0]);
        close(ready[1]);
        close(got[0]);
        close(got[1]);
    }
    if (a >= 0) close(a);
    row("flock.wait-then-get", ok);
}

/* Two holders of LOCK_SH that both ask for LOCK_EX: the old lock is dropped before the wait, so
 * one of them gets the lock and the other after its unlock. The parent bounds the wait. */
static void upgrade_two_sharers(void) {
    int ready[2], go[2], ok = 0;
    pid_t kids[2] = {-1, -1};
    if (pipe(ready) == 0 && pipe(go) == 0) {
        for (int i = 0; i < 2; i++) {
            kids[i] = fork();
            if (kids[i] == 0) {
                int b = open_file();
                char c = 'r';
                alarm(60);
                if (b < 0 || flock(b, LOCK_SH) != 0 || write(ready[1], &c, 1) != 1) _exit(2);
                /* Both hold the shared lock before either asks for the exclusive one. */
                if (read(go[0], &c, 1) != 1) _exit(3);
                if (flock(b, LOCK_EX) != 0 || flock(b, LOCK_UN) != 0) _exit(1);
                _exit(0);
            }
        }
        char c[2] = {'g', 'g'};
        int both = kids[0] > 0 && kids[1] > 0 && read(ready[0], &c[0], 1) == 1 &&
                   read(ready[0], &c[1], 1) == 1;
        c[0] = c[1] = 'g';
        if (both) both = write(go[1], c, 2) == 2;
        int done = 0;
        struct timespec t = {0, 5 * 1000000L};
        for (int i = 0; i < 4000 && both && done < 2; i++) {
            for (int k = 0; k < 2; k++) {
                int status = 0;
                if (kids[k] > 0 && waitpid(kids[k], &status, WNOHANG) == kids[k]) {
                    kids[k] = -1;
                    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) done++;
                    else done = 100;
                }
            }
            if (done < 2) nanosleep(&t, NULL);
        }
        ok = both && done == 2;
        for (int k = 0; k < 2; k++)
            if (kids[k] > 0) {
                kill(kids[k], SIGKILL);
                waitpid(kids[k], NULL, 0);
            }
        close(ready[0]);
        close(ready[1]);
        close(go[0]);
        close(go[1]);
    }
    row("flock.upgrade-two-sharers", ok);
}

/* Linux drops the old lock before it tests the new one, so a refused LOCK_NB change loses the
 * lock it had; the guest keeps it. */
static void upgrade_nb_drops(void) {
    int a = open_file(), b = open_file(), c = open_file(), ok = 0;
    if (a >= 0 && b >= 0 && c >= 0 && flock(a, LOCK_SH) == 0 && flock(b, LOCK_SH) == 0) {
        ok = refused(a, LOCK_EX) && flock(b, LOCK_UN) == 0;
        ok = ok && attempt(c, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    if (c >= 0) close(c);
    row("flock.upgrade-nb-drops", ok);
}

/* A directory takes a flock as a file does. */
static void directory(void) {
    int a = open("/tmp", O_RDONLY), b = open("/tmp", O_RDONLY), ok = 0;
    if (a >= 0 && b >= 0) {
        ok = flock(a, LOCK_EX | LOCK_NB) == 0 && refused(b, LOCK_SH);
        ok = ok && flock(a, LOCK_UN) == 0 && attempt(b, LOCK_EX | LOCK_NB) == 0;
    }
    if (a >= 0) close(a);
    if (b >= 0) close(b);
    row("flock.directory", ok);
}

static void errors(void) {
    int a = open_file(), ok = 0;
    if (a >= 0) {
        ok = attempt(a, 0) == EINVAL && attempt(a, LOCK_SH | LOCK_EX) == EINVAL &&
             attempt(a, LOCK_NB) == EINVAL && attempt(-1, LOCK_SH) == EBADF;
        /* The operation is checked before the descriptor. */
        ok = ok && attempt(-1, 0) == EINVAL && attempt(-1, LOCK_SH | LOCK_EX) == EINVAL;
        close(a);
        int closed = a;
        ok = ok && attempt(closed, LOCK_SH) == EBADF;
    }
    row("flock.errors", ok);
}

/* Linux takes the lock on a pipe, the guest answers ENOLCK (its pipes keep no locks). */
static void pipe_row(void) {
    int p[2], ok = 0;
    if (pipe(p) == 0) {
        ok = flock(p[0], LOCK_EX | LOCK_NB) == 0;
        close(p[0]);
        close(p[1]);
    }
    row("flock.pipe", ok);
}

void fdx_flock(void) {
    int fd = open(PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    ex_nb_other_open();
    dup_shares();
    fork_shares();
    unlock_by_duplicate();
    last_close_releases();
    open_independent();
    vs_fcntl_independent();
    eintr();
    wait_then_get();
    upgrade_two_sharers();
    upgrade_nb_drops();
    directory();
    errors();
    pipe_row();
    unlink(PATH);
}
