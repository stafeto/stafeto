/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com> */

/* The clones of the clock, pipe and terminal services that one user takes (#1835).
 *
 * "run" is a child with a label of its own, as an SSH server is. For each service a child
 * of it, user 1000, makes a chain of clones until the service refuses one and keeps them.
 * Beside it the superuser still forks and starts programs, and user 1001 still forks. Then
 * user 1001 takes what the service gives it too, and the superuser still forks. */

extern int stafeto_probe_clones_fill(unsigned service, int identified, int *refusal);
extern int stafeto_probe_clock_set_unsigned(void);

enum {
    CLOCK_CLONES, PIPE_CLONES, TERMINAL_CLONES,
    /* The share of one user (proto_wire::clones::USER_MOST) and the clones the requests
     * with no identity take at most (UNNAMED_MOST). */
    USER_SHARE = 192, UNNAMED_SHARE = 48,
    /* More than the 320 places of the table of each service. */
    ALL_CLONES = 400,
    /* The superuser's children that wait in the same tree: with them the hog's share and
     * the unnamed clones pass the 255 of one tree. */
    IDLE = 20,
};

struct filled {
    int named, named_refusal, unnamed, unnamed_refusal;
};

static const char *const SERVICE_NAMES[] = {"clock", "pipe", "terminal"};

static long long clock_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

/* A fork whose child ends at once: the errno of the refusal, 0 for none. */
static int fork_once(void) {
    pid_t pid = fork();
    if (pid == 0) _exit(7);
    if (pid < 0) return errno;
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 7)
        return EIO;
    return 0;
}

static int spawn_nothing(void) {
    char *args[] = {"posix-tty", "nothing", NULL};
    char *env[] = {NULL};
    pid_t pid = -1;
    int error = posix_spawn(&pid, "/bin/posix-tty", NULL, NULL, args, env);
    if (error != 0) return error;
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return EIO;
    return 0;
}

/* A fork by user `uid`, from a child of the caller that has taken that user. */
static int fork_of_user(uid_t uid) {
    pid_t pid = fork();
    if (pid == 0) _exit(setuid(uid) != 0 ? 1 : fork_once());
    if (pid < 0) return errno;
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return EIO;
    return WEXITSTATUS(status);
}

/* A child of user `uid` that takes what `service` gives it, says it in `*said` and holds it
 * until `*release` is closed. */
static pid_t holder(uid_t uid, unsigned service, struct filled *said, int *release) {
    int up[2], down[2];
    *said = (struct filled){-3, 0, 0, 0};
    *release = -1;
    if (pipe(up) != 0 || pipe(down) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(up[0]);
        close(down[1]);
        struct filled took = {-2, 0, 0, 0};
        if (setuid(uid) == 0) {
            /* The requests with no identity first: a session that has shown one counts
             * for its user whatever the next request brings. */
            if (service != CLOCK_CLONES)
                took.unnamed = stafeto_probe_clones_fill(service, 0, &took.unnamed_refusal);
            took.named = stafeto_probe_clones_fill(service, service != CLOCK_CLONES,
                                                   &took.named_refusal);
        }
        if (write(up[1], &took, sizeof took) != sizeof took) _exit(2);
        char go;
        _exit(read(down[0], &go, 1) == 0 ? 0 : 3);
    }
    close(up[1]);
    close(down[0]);
    if (pid > 0 && read(up[0], said, sizeof *said) != sizeof *said) said->named = -3;
    close(up[0]);
    *release = down[1];
    return pid;
}

static int end_holder(pid_t pid, int release) {
    int status = 0;
    close(release);
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status)
               && WEXITSTATUS(status) == 0 ? 0 : -1;
}

/* The checks of a line say their value, so that one run names every failure. */
static int wrong;
static void share_check(const char *what, const char *service, int got, int ok) {
    if (ok) return;
    say("posix-tty: clones of %s: %s gave %d\n", service, what, got);
    wrong++;
}

/* Children of the caller that hold their sessions and wait to be killed. */
static int idle_start(pid_t *idle) {
    for (int i = 0; i < IDLE; i++) {
        idle[i] = fork();
        if (idle[i] == 0)
            for (;;) pause();
        if (idle[i] < 0) return errno;
    }
    return 0;
}

static void idle_end(const pid_t *idle) {
    int status = 0;
    for (int i = 0; i < IDLE; i++)
        if (idle[i] > 0 && kill(idle[i], SIGKILL) == 0) waitpid(idle[i], &status, 0);
}

static int clone_shares_of(unsigned service) {
    const char *name = SERVICE_NAMES[service];
    struct filled first, second;
    int release = -1, other_release = -1;
    pid_t idle[IDLE] = {0};
    int started = idle_start(idle);
    share_check("the start of the idle children, errno", name, started, started == 0);
    pid_t hog = holder(1000, service, &first, &release);
    say("posix-tty: clones of %s: user 1000 holds %d (errno %d) and %d unnamed (errno %d)\n",
        name, first.named, first.named_refusal, first.unnamed, first.unnamed_refusal);
    if (service == CLOCK_CLONES) {
        share_check("the clones of user 1000", name, first.named, first.named == ALL_CLONES);
        share_check("the refusal of user 1000", name, first.named_refusal,
                    first.named_refusal == 0);
    } else {
        share_check("the share of user 1000", name, first.named, first.named == USER_SHARE);
        share_check("the refusal of user 1000", name, first.named_refusal,
                    first.named_refusal == EAGAIN);
        share_check("the unnamed clones of user 1000", name, first.unnamed,
                    first.unnamed == UNNAMED_SHARE);
        share_check("the refusal of the unnamed", name, first.unnamed_refusal,
                    first.unnamed_refusal == EAGAIN);
    }
    int error = fork_once();
    share_check("a fork of the superuser beside it, errno", name, error, error == 0);
    error = spawn_nothing();
    share_check("a spawn of the superuser beside it, errno", name, error, error == 0);
    error = fork_of_user(1001);
    share_check("a fork of user 1001 beside it, errno", name, error, error == 0);
    pid_t other = holder(1001, service, &second, &other_release);
    say("posix-tty: clones of %s: user 1001 holds %d beside it\n", name, second.named);
    error = fork_once();
    share_check("a fork of the superuser beside both, errno", name, error, error == 0);
    share_check("the end of user 1001's holder", name, 0, end_holder(other, other_release) == 0);
    share_check("the end of user 1000's holder", name, 0, end_holder(hog, release) == 0);
    /* The places come back: a second holder of user 1000 gets what the first did. */
    for (int try = 0; try < 50; try++) {
        hog = holder(1000, service, &second, &release);
        if (second.named == first.named) break;
        end_holder(hog, release);
        hog = -1;
        pause_ms(10);
    }
    share_check("the clones after the holder ended", name, second.named,
                second.named == first.named);
    if (hog > 0) end_holder(hog, release);
    idle_end(idle);
    return 0;
}

/* The superuser sets the clock through the session its child shares with every other child:
 * a request with no identity gets no right from that. */
static void clock_session_keeps_no_identity(void) {
    struct timespec now;
    pid_t pid = fork();
    if (pid == 0) {
        if (clock_gettime(CLOCK_REALTIME, &now) != 0 || clock_settime(CLOCK_REALTIME, &now) != 0)
            _exit(1);
        pid_t user = fork();
        if (user == 0) {
            if (setuid(1000) != 0) _exit(2);
            /* proto_clock::PERMISSION */
            _exit(stafeto_probe_clock_set_unsigned() == 403 ? 0 : 3);
        }
        int status = 0;
        if (user < 0 || waitpid(user, &status, 0) != user || !WIFEXITED(status)) _exit(4);
        _exit(WEXITSTATUS(status));
    }
    int status = 0;
    int got = pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status)
                  ? WEXITSTATUS(status) : -1;
    share_check("an unsigned SET of user 1000 after the superuser's", "clock", got, got == 0);
}

/* Fork and exec of one parent, and a burst of 32 children alive at once. */
static void clone_costs(void) {
    enum { ROUNDS = 20, BURST = 32 };
    long long best_spawn = -1, best_burst = -1, best_first = -1;
    for (int pass = 0; pass < 3; pass++) {
        long long start = clock_us();
        for (int i = 0; i < ROUNDS; i++) {
            pid_t pid = fork();
            if (pid == 0) {
                execl("/bin/posix-tty", "posix-tty", "nothing", (char *)NULL);
                _exit(9);
            }
            int status = 0;
            if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) wrong++;
        }
        long long took = (clock_us() - start) / ROUNDS;
        if (best_spawn < 0 || took < best_spawn) best_spawn = took;
        pid_t pids[BURST];
        start = clock_us();
        for (int i = 0; i < BURST; i++) {
            pids[i] = fork();
            if (pids[i] == 0) _exit(0);
        }
        for (int i = 0; i < BURST; i++)
            if (pids[i] < 0 || waitpid(pids[i], NULL, 0) != pids[i]) wrong++;
        took = clock_us() - start;
        if (best_burst < 0 || took < best_burst) best_burst = took;
        /* The first fork of a process: each child is a new one. */
        long long sum = 0;
        for (int i = 0; i < ROUNDS; i++) {
            int said[2];
            if (pipe(said) != 0) { wrong++; break; }
            pid_t pid = fork();
            if (pid == 0) {
                long long begin = clock_us();
                pid_t inner = fork();
                if (inner == 0) _exit(0);
                long long spent = clock_us() - begin;
                if (inner < 0 || waitpid(inner, NULL, 0) != inner
                    || write(said[1], &spent, sizeof spent) != sizeof spent) _exit(1);
                _exit(0);
            }
            long long spent = 0;
            if (read(said[0], &spent, sizeof spent) != sizeof spent) wrong++;
            waitpid(pid, NULL, 0);
            close(said[0]);
            close(said[1]);
            sum += spent;
        }
        if (best_first < 0 || sum / ROUNDS < best_first) best_first = sum / ROUNDS;
    }
    say("posix-tty: clone costs: fork+exec %lld us, burst of 32 %lld us, first fork %lld us\n",
        best_spawn, best_burst, best_first);
}

static int clone_shares(void) {
    wrong = 0;
    clone_costs();
    for (unsigned service = CLOCK_CLONES; service <= TERMINAL_CLONES; service++)
        clone_shares_of(service);
    clock_session_keeps_no_identity();
    if (wrong != 0) {
        say("posix-tty: clone shares: %d checks failed\n", wrong);
        return 90;
    }
    say("posix-tty: clone shares ok\n");
    return 0;
}
