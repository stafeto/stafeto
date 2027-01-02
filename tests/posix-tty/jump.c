// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

/* A siglongjmp out of a SIGINT handler while the program is inside the C library, as a shell
 * leaves a builtin on Ctrl-C: the next call of the same kind must still end, and a call that
 * waited in a service leaves nothing behind there (#1952). Handlers that
 * allocate or fork over an interrupted allocation, too (#1951). Each row runs in a child; a call
 * that waits for ever is ended by an alarm. */

static sigjmp_buf jump_back;
/* The write end of a pipe to the parent, for what a child cannot print itself. */
static int jump_note;
static volatile sig_atomic_t jump_armed, jump_fired, jump_round;

static void jump_handler(int number) {
    (void)number;
    jump_fired = 1;
    if (jump_armed) {
        jump_armed = 0;
        siglongjmp(jump_back, 1);
    }
}

static volatile sig_atomic_t jump_after;

/* No formatting here: the C library may be in any state. */
static void jump_alarm(int number) {
    (void)number;
    char line[] = "posix-tty: jump: stuck ?, round ?????\n";
    char *at = strchr(line, '?');
    *at = jump_after ? 'A' : 'B'; /* after the jump, or before the signal */
    int round = jump_round;
    char *r = strstr(line, "?????");
    for (int i = 4, n = round; i >= 0; i--, n /= 10) r[i] = '0' + n % 10;
    write(1, line, sizeof line - 1);
    _exit(40);
}

static int jump_timer(timer_t *timer) {
    struct sigaction action = {0};
    action.sa_handler = jump_handler;
    if (sigaction(SIGINT, &action, NULL) != 0) return 1;
    action.sa_handler = jump_alarm;
    if (sigaction(SIGALRM, &action, NULL) != 0) return 1;
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    return timer_create(CLOCK_MONOTONIC, &event, timer);
}

/* SIGINT once, after a random delay of 1 to 200 us. */
static int jump_arm(timer_t timer) {
    struct itimerspec one = {0};
    one.it_value.tv_nsec = 1000 + rand() % 199000;
    jump_fired = 0;
    jump_armed = 1;
    return timer_settime(timer, 0, &one, NULL);
}

/* A jump between two calls leaks the block in hand: the sizes are small. */
static int jump_malloc(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    for (jump_round = 0; jump_round < 10000; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            CHECK(jump_arm(timer) == 0);
            while (!jump_fired) {
                void *volatile p = malloc(8 + rand() % 32);
                p = realloc(p, 8 + rand() % 128);
                free(p);
            }
            jump_armed = 0;
        }
        jump_after = 1;
        alarm(2);
        void *volatile p = malloc(8);
        CHECK(p != NULL);
        free(p);
        alarm(0);
    }
    return 0;
}

static int jump_stdio(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    FILE *sink = fopen("/dev/null", "w");
    CHECK(sink != NULL);
    for (jump_round = 0; jump_round < 500; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            CHECK(jump_arm(timer) == 0);
            while (!jump_fired) {
                fprintf(sink, "%d\n", (int)jump_round);
                fflush(sink);
            }
            jump_armed = 0;
        }
        jump_after = 1;
        alarm(2);
        CHECK(fprintf(sink, "after\n") == 6);
        CHECK(fflush(sink) == 0);
        FILE *other = fopen("/dev/null", "w");
        CHECK(other != NULL && fclose(other) == 0);
        alarm(0);
    }
    return 0;
}

/* The same signals with a handler that returns: no jump, so every round must end. */
static int jump_control(void) {
    timer_t timer;
    CHECK(jump_timer(&timer) == 0);
    FILE *sink = fopen("/dev/null", "w");
    CHECK(sink != NULL);
    for (jump_round = 0; jump_round < 500; jump_round++) {
        alarm(5);
        struct itimerspec one = {0};
        one.it_value.tv_nsec = 1000 + rand() % 199000;
        jump_fired = 0;
        jump_armed = 0;
        CHECK(timer_settime(timer, 0, &one, NULL) == 0);
        while (!jump_fired) {
            void *volatile p = malloc(8);
            free(p);
            fprintf(sink, "%d\n", (int)jump_round);
            fflush(sink);
        }
        alarm(0);
    }
    return 0;
}

/* The depth of the calling thread's critical sections: the layer's flags word lies 24 bytes into
 * the block, 32 bytes into the TCB, and counts sections from bit 22. */
static unsigned jump_depth(void) {
    char **tp;
    __asm__("mrs %0, tpidr_el0" : "=r"(tp));
    return *(volatile unsigned *)(*tp + 56) >> 22;
}

static void jump_allocates(void) {
    void *volatile p = malloc(8 + rand() % 512);
    free(p);
}

static volatile sig_atomic_t jump_hits;
static void jump_mallocs_handler(int number) {
    (void)number;
    jump_hits++;
    jump_allocates();
}

static int jump_periodic(void (*handler)(int), timer_t *timer, long period_ns) {
    struct sigaction action = {0};
    action.sa_handler = handler;
    action.sa_flags = SA_RESTART;
    if (sigaction(SIGINT, &action, NULL) != 0) return 1;
    action.sa_handler = jump_alarm;
    if (sigaction(SIGALRM, &action, NULL) != 0) return 1;
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    if (timer_create(CLOCK_MONOTONIC, &event, timer) != 0) return 1;
    struct itimerspec every = {{0, period_ns}, {0, period_ns}};
    return timer_settime(*timer, 0, &every, NULL);
}

/* A handler that allocates over an interrupted allocation. */
static int jump_handler_mallocs(void) {
    timer_t timer;
    alarm(30);
    CHECK(jump_periodic(jump_mallocs_handler, &timer, 150000) == 0);
    while (jump_hits < 2000) jump_allocates();
    CHECK(timer_delete(timer) == 0);
    CHECK(jump_depth() == 0);
    alarm(0);
    return 0;
}

static void jump_fork_child(void) {
    alarm(5);
    if (jump_depth() != 0) _exit(41);
    for (int i = 0; i < 20; i++) jump_allocates();
    if (jump_depth() != 0) _exit(42);
    _exit(0);
}

static volatile sig_atomic_t jump_forks, jump_fork_failed;
static void jump_forks_handler(int number) {
    (void)number;
    int saved = errno;
    pid_t child = fork();
    if (child == 0) jump_fork_child();
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        jump_fork_failed = 1;
    jump_forks++;
    errno = saved;
}

/* A handler that forks over an interrupted allocation; the child allocates. */
static int jump_handler_forks(void) {
    timer_t timer;
    struct sigaction action = {0};
    action.sa_handler = jump_forks_handler;
    action.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGINT, &action, NULL) == 0);
    action.sa_handler = jump_alarm;
    CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGINT;
    CHECK(timer_create(CLOCK_MONOTONIC, &event, &timer) == 0);
    for (jump_round = 0; jump_round < 50; jump_round++) {
        struct itimerspec one = {0};
        one.it_value.tv_nsec = 1000 + rand() % 199000;
        int before = jump_forks;
        alarm(10);
        CHECK(timer_settime(timer, 0, &one, NULL) == 0);
        while (jump_forks == before) jump_allocates();
        alarm(0);
        CHECK(!jump_fork_failed && jump_depth() == 0);
    }
    return 0;
}

static void jump_none(void) {}

/* A handler that allocates while the thread forks: none runs while fork holds the allocator's
 * lock, whose section stays to the end of the handlers of fork. The locks fork takes before it
 * (aio, timers, streams, keys, time, the exit functions) and the list of fork's handlers are held
 * for a moment with no section, and a handler that jumps or forks there can still hang (#1955).
 * The parent registers an exit function after each fork: that list and the allocator are free. */
static int jump_signals_in_fork(void) {
    timer_t timer;
    alarm(60);
    CHECK(jump_periodic(jump_mallocs_handler, &timer, 2000000) == 0);
    for (jump_round = 0; jump_round < 50; jump_round++) {
        pid_t child = fork();
        if (child == 0) jump_fork_child();
        CHECK(child > 0 && atexit(jump_none) == 0);
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        CHECK(jump_depth() == 0);
    }
    CHECK(timer_delete(timer) == 0);
    alarm(0);
    return 0;
}

static void *jump_allocator_thread(void *arg) {
    for (unsigned turn = 0;; turn++) {
        jump_allocates();
        /* Now and then a larger block: allocated, moved and freed inside the
         * section. */
        if (turn % 64 == 0) {
            void *volatile big = malloc(20 << 10);
            big = realloc(big, 60 << 10);
            free(big);
        }
    }
    return arg;
}

/* Two threads in the allocator while a third forks, its child execs, and at the end the process
 * with its threads execs. The blocks stay small: this program is a child of fork with a quota of
 * about 1 MiB, and blocks of 256 KiB and more leave less than the 68 KiB that execve takes from
 * its caller, so it answers ENOMEM (#1956). */
static int jump_threads_fork_exec(void) {
    struct sigaction action = {0};
    action.sa_handler = jump_alarm;
    CHECK(sigaction(SIGALRM, &action, NULL) == 0);
    char *args[] = {"posix-tty", "noop", NULL};
    char *environment[] = {NULL};
    alarm(60);
    pthread_t threads[2];
    /* Small stacks: each child of fork and its new image take the process's memory again. */
    pthread_attr_t small_stack;
    CHECK(pthread_attr_init(&small_stack) == 0 && pthread_attr_setstacksize(&small_stack, 128 << 10) == 0);
    for (int i = 0; i < 2; i++) CHECK(pthread_create(&threads[i], &small_stack, jump_allocator_thread, NULL) == 0);
    for (jump_round = 0; jump_round < 10; jump_round++) {
        pid_t child = fork();
        if (child == 0) {
            alarm(10);
            for (int i = 0; i < 20; i++) jump_allocates();
            if (jump_depth() != 0) _exit(41);
            execve("/bin/posix-tty", args, environment);
            say("posix-tty: jump: execve of round %d gave errno %d\n", (int)jump_round, errno);
            _exit(43);
        }
        CHECK(child > 0);
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            say("posix-tty: jump: the child of round %d ended with status %x\n", (int)jump_round, status);
            return 45;
        }
        CHECK(jump_depth() == 0);
        jump_allocates();
    }
    execve("/bin/posix-tty", args, environment);
    return 44;
}

#define TTY_CHECK(cond) do { if (!(cond)) { char text[120]; \
    int n = snprintf(text, sizeof text, "\nposix-tty: jump: tty check at line %d, errno %d, round %d: %s\n", \
        __LINE__, errno, (int)jump_round, #cond); \
    write(jump_note, text, (size_t)n); return 20; } } while (0)

/* Row B: a jump out of a write that waits for room in the terminal; the next blocking write, by a
 * new descriptor of /dev/console, must take its byte. The control's handler returns. */
static int jump_tty_rounds(int jumps) {
    timer_t timer;
    TTY_CHECK(jump_timer(&timer) == 0);
    /* The handler that jumps runs on the smallest stack a program may give it: the cancel of
     * the write it leaves is sent from there. */
    /* Below it lies memory that must stay as painted. */
    static char small[3 * MINSIGSTKSZ];
    memset(small, 0xaa, sizeof small);
    stack_t stack = {.ss_sp = small + 2 * MINSIGSTKSZ, .ss_size = MINSIGSTKSZ};
    struct sigaction action = {0};
    action.sa_handler = jump_handler;
    action.sa_flags = SA_ONSTACK;
    TTY_CHECK(sigaltstack(&stack, NULL) == 0 && sigaction(SIGINT, &action, NULL) == 0);
    char filler[256];
    memset(filler, ' ', sizeof filler);
    filler[sizeof filler - 1] = '\r';
    for (jump_round = 0; jump_round < 300; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            TTY_CHECK(jump_arm(timer) == 0);
            if (!jumps) jump_armed = 0;
            while (!jump_fired) write(1, filler, sizeof filler);
            jump_armed = 0;
        }
        jump_after = 1;
        alarm(2);
        int fd = open("/dev/console", O_RDWR | O_NOCTTY);
        TTY_CHECK(fd > 2);
        TTY_CHECK(dup2(fd, 1) == 1);
        errno = 0;
        TTY_CHECK(write(1, "\r", 1) == 1);
        TTY_CHECK(close(fd) == 0);
        alarm(0);
    }
    size_t untouched = 0;
    while (untouched < sizeof small && (unsigned char)small[untouched] == 0xaa) untouched++;
    say("posix-tty: jump: the alternate stack used %d of %d bytes\n", (int)(sizeof small - untouched), (int)MINSIGSTKSZ);
    TTY_CHECK(untouched >= 2 * MINSIGSTKSZ);
    return 0;
}

static int jump_tty(void) { return jump_tty_rounds(1); }
static int jump_tty_control(void) { return jump_tty_rounds(0); }

/* A jump out of a call that waits in a service leaves no operation behind (#1952). The service
 * holds few places for them: eight in all for a terminal, sixteen for a session of the pipe
 * service; so the rows jump twenty times and then ask for one more wait. */

#define WAITS_ROUNDS 20

#define WAIT_CHECK(cond) do { if (!(cond)) { char text[140]; \
    int n = snprintf(text, sizeof text, "jump: check at line %d, errno %d, round %d: %s", \
        __LINE__, errno, (int)jump_round, #cond); \
    write(jump_note, text, (size_t)n); return 20; } } while (0)

/* SIGINT once, after `ns`. With `jumps` the handler jumps, else it returns. */
static int jump_in(timer_t timer, long ns, int jumps) {
    struct itimerspec one = {0};
    one.it_value.tv_nsec = ns;
    jump_fired = 0;
    jump_armed = jumps;
    return timer_settime(timer, 0, &one, NULL);
}

/* A read that has to wait, ended by a handler that returns: EINTR while the service still takes
 * a waiting reader. */
static int jump_still_waits(timer_t timer, int fd) {
    char byte;
    jump_after = 1;
    alarm(5);
    WAIT_CHECK(jump_in(timer, 20000000, 0) == 0);
    errno = 0;
    ssize_t got = read(fd, &byte, 1);
    WAIT_CHECK(got == -1 && errno == EINTR);
    alarm(0);
    jump_after = 0;
    return 0;
}

static int jump_reads(timer_t timer, int fd) {
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            char byte;
            WAIT_CHECK(jump_in(timer, 3000000, 1) == 0);
            ssize_t got = read(fd, &byte, 1);
            (void)got;
            WAIT_CHECK(!"the read ended before the signal");
        }
        alarm(0);
    }
    return jump_still_waits(timer, fd);
}

static int jump_terminal_read(void) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    int fd = open("/dev/console", O_RDONLY | O_NOCTTY);
    WAIT_CHECK(fd > 2);
    return jump_reads(timer, fd);
}

static int jump_pipe_read(void) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    int p[2];
    WAIT_CHECK(pipe(p) == 0);
    int status = jump_reads(timer, p[0]);
    if (status != 0) return status;
    char byte = 0;
    WAIT_CHECK(write(p[1], "x", 1) == 1 && read(p[0], &byte, 1) == 1 && byte == 'x');
    return 0;
}

static int jump_pipe_write(void) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    int p[2];
    WAIT_CHECK(pipe(p) == 0);
    static char block[4096];
    WAIT_CHECK(fcntl(p[1], F_SETFL, O_NONBLOCK) == 0);
    while (write(p[1], block, sizeof block) > 0) {}
    while (write(p[1], block, 1) > 0) {}
    WAIT_CHECK(errno == EAGAIN && fcntl(p[1], F_SETFL, 0) == 0);
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            WAIT_CHECK(jump_in(timer, 3000000, 1) == 0);
            ssize_t put = write(p[1], block, 1);
            (void)put;
            WAIT_CHECK(!"the write ended before the signal");
        }
        alarm(0);
    }
    jump_after = 1;
    alarm(5);
    WAIT_CHECK(jump_in(timer, 20000000, 0) == 0);
    errno = 0;
    ssize_t put = write(p[1], block, 1);
    WAIT_CHECK(put == -1 && errno == EINTR);
    return 0;
}

static void jump_thread_exits(int number) {
    (void)number;
    pthread_exit(NULL);
}

static void *jump_reader_thread(void *fd) {
    char byte;
    ssize_t got = read(*(int *)fd, &byte, 1);
    (void)got;
    return fd;
}

/* A handler that ends its thread inside a read. */
static int jump_thread_end(void) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    struct sigaction action = {0};
    action.sa_handler = jump_thread_exits;
    WAIT_CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    int p[2];
    WAIT_CHECK(pipe(p) == 0);
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        alarm(5);
        pthread_t thread;
        void *result = p;
        struct timespec pause = {0, 3000000};
        WAIT_CHECK(pthread_create(&thread, NULL, jump_reader_thread, p) == 0);
        nanosleep(&pause, NULL);
        WAIT_CHECK(pthread_kill(thread, SIGUSR1) == 0);
        WAIT_CHECK(pthread_join(thread, &result) == 0 && result == NULL);
        alarm(0);
    }
    return jump_still_waits(timer, p[0]);
}

static int jump_inner_fd;
static timer_t jump_second;

/* The handler of the first signal waits in a read of its own, which the second jumps out of. */
static void jump_reads_in_handler(int number) {
    (void)number;
    struct itimerspec one = {0};
    one.it_value.tv_nsec = 3000000;
    jump_armed = 1;
    timer_settime(jump_second, 0, &one, NULL);
    char byte;
    ssize_t got = read(jump_inner_fd, &byte, 1);
    (void)got;
    _exit(44);
}

static int jump_nested(void) {
    timer_t timer, first;
    WAIT_CHECK(jump_timer(&timer) == 0);
    struct sigaction action = {0};
    action.sa_handler = jump_reads_in_handler;
    WAIT_CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGUSR1;
    WAIT_CHECK(timer_create(CLOCK_MONOTONIC, &event, &first) == 0);
    jump_second = timer;
    int outer[2], inner[2];
    WAIT_CHECK(pipe(outer) == 0 && pipe(inner) == 0);
    jump_inner_fd = inner[0];
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            struct itimerspec one = {0};
            one.it_value.tv_nsec = 3000000;
            jump_armed = 0;
            WAIT_CHECK(timer_settime(first, 0, &one, NULL) == 0);
            char byte;
            ssize_t got = read(outer[0], &byte, 1);
            (void)got;
            WAIT_CHECK(!"the read ended before the signals");
        }
        alarm(0);
    }
    int status = jump_still_waits(timer, outer[0]);
    return status != 0 ? status : jump_still_waits(timer, inner[0]);
}

/* The handler returns late enough for the child to have ended, then jumps. */
static void jump_slow_handler(int number) {
    (void)number;
    struct timespec pause = {0, 20000000};
    nanosleep(&pause, NULL);
    if (jump_armed) {
        jump_armed = 0;
        siglongjmp(jump_back, 1);
    }
}

/* A jump out of waitpid as the child ends: the child is still there to be waited for. */
static int jump_waitpid(void) {
    struct sigaction action = {0};
    action.sa_handler = jump_slow_handler;
    WAIT_CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        static volatile pid_t child;
        alarm(5);
        child = 0;
        if (sigsetjmp(jump_back, 1) == 0) {
            jump_armed = 1;
            child = fork();
            WAIT_CHECK(child >= 0);
            if (child == 0) {
                struct timespec pause = {0, 5000000};
                nanosleep(&pause, NULL);
                kill(getppid(), SIGUSR1);
                _exit(7);
            }
            int status;
            pid_t got = waitpid(child, &status, 0);
            (void)got;
            WAIT_CHECK(!"waitpid ended before the signal");
        }
        int status = 0;
        WAIT_CHECK(child > 0);
        WAIT_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7);
        alarm(0);
    }
    return 0;
}

/* The other user of the terminal: its writes and reads meet no refusal while this process jumps
 * out of blocked writes. Ends when the pipe closes. */
static int jump_neighbour(int stop) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    WAIT_CHECK(fd > 2);
    WAIT_CHECK(fcntl(stop, F_SETFL, O_NONBLOCK) == 0);
    char byte;
    for (jump_round = 0; read(stop, &byte, 1) != 0; jump_round++) {
        alarm(5);
        errno = 0;
        WAIT_CHECK(write(fd, "\r", 1) == 1);
        WAIT_CHECK(jump_in(timer, 2000000, 0) == 0);
        errno = 0;
        ssize_t got = read(fd, &byte, 1);
        WAIT_CHECK(got == -1 && errno == EINTR);
        alarm(0);
    }
    return 0;
}

static int jump_two_processes(void) {
    timer_t timer;
    int stop[2];
    WAIT_CHECK(pipe(stop) == 0);
    pid_t child = fork();
    WAIT_CHECK(child >= 0);
    if (child == 0) {
        close(stop[1]);
        _exit(jump_neighbour(stop[0]));
    }
    close(stop[0]);
    WAIT_CHECK(jump_timer(&timer) == 0);
    char filler[256];
    memset(filler, ' ', sizeof filler);
    filler[sizeof filler - 1] = '\r';
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            WAIT_CHECK(jump_in(timer, 20000000, 1) == 0);
            while (!jump_fired) write(1, filler, sizeof filler);
            jump_armed = 0;
        }
        alarm(0);
    }
    close(stop[1]);
    int status = 0;
    alarm(10);
    WAIT_CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return 0;
}

/* A read of a pipe whose descriptor another thread closed, left by a jump while another signal
 * keeps coming: the close of the description goes out all the same, and the writer learns of
 * it. */
static pthread_t jump_victim;
static timer_t jump_storm;

static int jump_storm_every(long ns) {
    struct itimerspec every = {0};
    every.it_value.tv_nsec = ns;
    every.it_interval.tv_nsec = ns;
    return timer_settime(jump_storm, 0, &every, NULL);
}

static void jump_ignore(int signal) { (void)signal; }

static void *jump_closer(void *arg) {
    int fd = *(int *)arg;
    sigset_t storm;
    sigemptyset(&storm);
    sigaddset(&storm, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &storm, NULL);
    struct timespec pause = {0, 5000000};
    nanosleep(&pause, NULL);
    close(fd);
    /* A second signal, again and again, over the whole of the jump. */
    jump_storm_every(100000);
    pthread_kill(jump_victim, SIGINT);
    return NULL;
}

static int jump_closed_read(void) {
    struct sigaction action = {0};
    action.sa_handler = jump_handler;
    WAIT_CHECK(sigaction(SIGINT, &action, NULL) == 0);
    action.sa_handler = jump_ignore;
    action.sa_flags = SA_RESTART;
    WAIT_CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    WAIT_CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
    jump_victim = pthread_self();
    struct sigevent event = {0};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGUSR1;
    WAIT_CHECK(timer_create(CLOCK_MONOTONIC, &event, &jump_storm) == 0);
    for (jump_round = 0; jump_round < WAITS_ROUNDS; jump_round++) {
        static int ends[2];
        static pthread_t closer;
        alarm(5);
        WAIT_CHECK(pipe(ends) == 0);
        jump_armed = 1;
        jump_fired = 0;
        if (sigsetjmp(jump_back, 1) == 0) {
            char byte;
            WAIT_CHECK(pthread_create(&closer, NULL, jump_closer, &ends[0]) == 0);
            ssize_t got = read(ends[0], &byte, 1);
            (void)got;
            WAIT_CHECK(!"the read ended before the jump");
        }
        WAIT_CHECK(jump_storm_every(0) == 0);
        WAIT_CHECK(pthread_join(closer, NULL) == 0);
        errno = 0;
        WAIT_CHECK(write(ends[1], "x", 1) == -1 && errno == EPIPE);
        WAIT_CHECK(close(ends[1]) == 0);
        alarm(0);
    }
    return 0;
}

/* `tcsetattr` with TCSADRAIN waits for the output as `tcdrain` does and keeps no record of
 * recovery: a jump out of it gives its place back. The terminal is the slave of a pty whose
 * master reads nothing. */
static int jump_drains(void) {
    timer_t timer;
    WAIT_CHECK(jump_timer(&timer) == 0);
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    WAIT_CHECK(master >= 0 && grantpt(master) == 0 && unlockpt(master) == 0);
    int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    WAIT_CHECK(slave >= 0);
    struct termios settings;
    WAIT_CHECK(tcgetattr(slave, &settings) == 0);
    WAIT_CHECK(write(slave, "x", 1) == 1);
    /* At every moment of the call, from its start on. */
    for (jump_round = 0; jump_round < 300; jump_round++) {
        jump_after = 0;
        alarm(5);
        if (sigsetjmp(jump_back, 1) == 0) {
            WAIT_CHECK(jump_arm(timer) == 0);
            tcsetattr(slave, TCSADRAIN, &settings);
            WAIT_CHECK(!"the drain ended before the signal");
        }
        alarm(0);
    }
    /* The drain asks again while no place is free; a read is refused. */
    return jump_still_waits(timer, slave);
}

/* Readers of the terminal on small stacks. */
static int jump_readers(int *fd, int count) {
    pthread_attr_t small_stack;
    if (pthread_attr_init(&small_stack) != 0 || pthread_attr_setstacksize(&small_stack, 64 << 10) != 0) return 1;
    for (int i = 0; i < count; i++) {
        pthread_t thread;
        if (pthread_create(&thread, &small_stack, jump_reader_thread, fd) != 0) return 1;
    }
    struct timespec pause = {0, 100000000};
    return nanosleep(&pause, NULL);
}

/* The new image of the row `exec`: with five readers of its own a sixth read still waits. Had
 * the three of the old image kept their places, it would be the ninth. */
static int jump_after_exec(void) {
    timer_t timer;
    if (jump_timer(&timer) != 0) return 51;
    static int fd;
    fd = open("/dev/console", O_RDONLY | O_NOCTTY);
    if (fd <= 2) return 52;
    char byte;
    alarm(5);
    if (jump_readers(&fd, 5) != 0) return 53;
    if (jump_in(timer, 20000000, 0) != 0) return 54;
    errno = 0;
    if (read(fd, &byte, 1) != -1 || errno != EINTR) return 55;
    return 0;
}

/* exec while three threads wait on the terminal: their places go with the old image. */
static int jump_exec(void) {
    static int fd;
    fd = open("/dev/console", O_RDONLY | O_NOCTTY);
    WAIT_CHECK(fd > 2);
    alarm(10);
    WAIT_CHECK(jump_readers(&fd, 3) == 0);
    char *args[] = {"posix-tty", "after-exec", NULL};
    char *environment[] = {NULL};
    execve("/bin/posix-tty", args, environment);
    WAIT_CHECK(!"execve returned");
    return 0;
}

static int jump_row(const char *name, int (*row)(void)) {
    say("posix-tty: jump: %s begins\n", name);
    int note[2];
    CHECK(pipe(note) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        jump_note = note[1];
        int status = row();
        _exit(status);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    close(note[1]);
    char text[160] = {0};
    if (read(note[0], text, sizeof text - 1) > 0) say("\n%s\n", text);
    close(note[0]);
    say("\nposix-tty: jump: %s: %s %d\n", name,
        WIFSIGNALED(status) ? "signal" : "exit",
        WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
    return status != 0;
}

/* Every row runs, then the count of the red ones decides. */
static int sigjump(void) {
    int red = jump_row("control", jump_control);
    red += jump_row("malloc", jump_malloc);
    red += jump_row("stdio", jump_stdio);
    red += jump_row("handler-mallocs", jump_handler_mallocs);
    red += jump_row("handler-forks", jump_handler_forks);
    red += jump_row("signals-in-fork", jump_signals_in_fork);
    red += jump_row("threads-fork-exec", jump_threads_fork_exec);
    red += jump_row("tty-control", jump_tty_control);
    red += jump_row("tty-write", jump_tty);
    red += jump_row("terminal-read", jump_terminal_read);
    red += jump_row("pipe-read", jump_pipe_read);
    red += jump_row("pipe-write", jump_pipe_write);
    red += jump_row("thread-end", jump_thread_end);
    red += jump_row("nested", jump_nested);
    red += jump_row("waitpid", jump_waitpid);
    red += jump_row("two-processes", jump_two_processes);
    red += jump_row("closed-read", jump_closed_read);
    red += jump_row("drain", jump_drains);
    red += jump_row("exec", jump_exec);
    CHECK(red == 0);
    say("posix-tty: jump rows ok\n");
    return 0;
}
